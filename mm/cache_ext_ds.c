/*
 * BPF-Exposed data structures for cache_ext.
 */

#include <linux/atomic.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/cache_ext.h>
#include <linux/list.h>
#include <linux/limits.h>
#include <linux/memcontrol.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/spinlock.h>

MODULE_LICENSE("GPL");

/* Legacy pop has only an opaque handle, no memcg. Validate it without
 * dereferencing a potentially retired address. Only create/retire/pop use
 * this index; ordinary list operations use the per-memcg registry.
 */
static DEFINE_HASHTABLE(cache_ext_live_lists, 8);
static DEFINE_SPINLOCK(cache_ext_live_lists_lock);

static struct cache_ext_list *cache_ext_list_lookup_handle(u64 handle)
{
  struct cache_ext_list *list, *found = NULL;
  unsigned long flags;

  /* Caller holds cache_ext_srcu until it finishes using the result. */
  spin_lock_irqsave(&cache_ext_live_lists_lock, flags);
  hash_for_each_possible(cache_ext_live_lists, list, global_node, handle)
    if ((u64)list == handle) {
      found = list;
      break;
    }
  spin_unlock_irqrestore(&cache_ext_live_lists_lock, flags);
  return found;
}

static void cache_ext_list_release(struct rcu_head *head)
{
  struct cache_ext_list *list = container_of(head, struct cache_ext_list, retire);

  css_put(&list->owner->css);
  kfree(list);
}

/******************************************************************************
 * Linked List ****************************************************************
 *****************************************************************************/

// TODO: In BPF, we need to add the ability to iterate through the linked list.

/*
 * How does BPF add its own data to a data structure node?
 * - Solution 1: Embed the `cache_ext_list_node` in a BPF-defined struct and
 *               use `bpf_obj_new`. The problem is who initializes the
 *				 `cache_ext_list_node`.
 * - Solution 2: Use some page-local storage to store the BPF data.
 * - Solution 3: Use a map from node to data in BPF. This is slower but easier
 *               to start with we will start here.
 */

struct cache_ext_list* cache_ext_list_alloc(void)
{
  /**
   * 重要修改：init逻辑移入SEC("iter/cgroup")
   * 在RCU临界区不允许睡眠
   * GFP_KERNEL 改 GFP_ATOMIC
   */
  // struct cache_ext_list* list =
  //     kmalloc(sizeof(struct cache_ext_list), GFP_KERNEL);
  struct cache_ext_list* list =
      kzalloc(sizeof(struct cache_ext_list), GFP_ATOMIC);
  if (!list)
  {
    return NULL;
  }
  INIT_LIST_HEAD(&list->head);
  INIT_HLIST_NODE(&list->h_node);
  INIT_HLIST_NODE(&list->global_node);
  list->registry = NULL;
  list->owner = NULL;
  list->retired = false;
  return list;
}

struct cache_ext_list_node* cache_ext_list_node_alloc(struct folio* folio)
{
  struct cache_ext_list_node* node =
      kzalloc(sizeof(struct cache_ext_list_node), GFP_NOWAIT);
  if (!node)
  {
    return NULL;
  }
  INIT_LIST_HEAD(&node->node);
  INIT_LIST_HEAD(&node->all_node);
  node->folio = folio;
  atomic_set(&node->pin_count, 0);
  atomic_set(&node->state, 0);
  return node;
}

void cache_ext_list_node_free_removed(struct cache_ext_list_node* node)
{
  if (atomic_read(&node->pin_count) > 0)
    return;

  if (cache_ext_list_node_try_mark_freed(node))
    kfree_rcu(node, rcu);
}

void cache_ext_list_node_free(struct cache_ext_list_node* node)
{
  if (!node)
    return;
  cache_ext_list_node_mark_removed(node);
  cache_ext_list_node_free_removed(node);
}

bool cache_ext_list_node_try_pin(struct cache_ext_list_node* node)
{
  /* Caller holds registry->lock (read or write), excluding migration_begin.
   * A successful pin keeps node->folio immutable until its matching unpin.
   */
  if (!node || cache_ext_list_node_removed(node) ||
      cache_ext_list_node_freed(node) ||
      cache_ext_list_node_migrating(node) || !node->folio)
    return false;

  if (!folio_try_get(node->folio))
    return false;

  atomic_inc(&node->pin_count);
  return true;
}

/* Common final-pin arbitration. Callers must not touch node after this. */
static __always_inline void cache_ext_list_node_put_pin(struct cache_ext_list_node* node)
{
  if (atomic_dec_and_test(&node->pin_count) &&
      cache_ext_list_node_removed(node) &&
      cache_ext_list_node_try_mark_freed(node))
    kfree_rcu(node, rcu);
}

void cache_ext_list_node_unpin(struct cache_ext_list_node* node)
{
  if (!node)
    return;

  if (node->folio)
    folio_put(node->folio);

  cache_ext_list_node_put_pin(node);
}

void cache_ext_list_node_unpin_for_reclaim(struct cache_ext_list_node* node)
{
  /* The successful isolator now owns the try_pin folio reference. Dropping
   * it here would leave reclaim without its isolation reference. Migration
   * could not rebind node->folio while this candidate pin was outstanding.
   */
  cache_ext_list_node_put_pin(node);
}

/* Exported native migration helpers also have callers outside
 * move_to_new_folio (e.g. device migration). Reject a tracked source unless
 * the caller has entered the binding transaction, rather than silently
 * migrating its mapping and leaving a stale node. src is locked by caller.
 */
bool cache_ext_migration_mapping_ready(struct folio *src)
{
  struct cache_ext_list_node *node;
  bool ready;

  rcu_read_lock();
  node = READ_ONCE(src->cache_ext_node);
  ready = !node || (READ_ONCE(node->folio) == src &&
                   cache_ext_list_node_migrating(node) &&
                   !cache_ext_list_node_removed(node) &&
                   !cache_ext_list_node_freed(node));
  rcu_read_unlock();
  return ready;
}

/* Called with src and dst locked, BEFORE the filesystem migration callback.
 * Never hold registry->lock across that callback: copying, filesystem work
 * and fallback writeout may sleep or take locks in the opposite order.
 */
int cache_ext_migration_begin(struct folio *src, struct folio *dst,
                             struct cache_ext_migration *migration)
{
  struct cache_ext_list_node *node;
  struct cache_ext_ds_registry *registry;
  unsigned long flags;
  int ret = 0;

  migration->node = NULL;
  migration->registry = NULL;
  /* Do not overwrite a destination binding, even on an untracked source. */
  if (READ_ONCE(dst->cache_ext_node))
    return -EAGAIN;

  rcu_read_lock();
  node = READ_ONCE(src->cache_ext_node);
  if (!node)
    goto out_rcu;

  /* Registries are per NUMA node today; policy list ownership cannot be
   * silently moved to a different registry. Support that separately.
   */
  if (!folio_memcg(src) || folio_nid(src) != folio_nid(dst) ||
      folio_is_zone_device(src) || folio_is_zone_device(dst) ||
      folio_nr_pages(src) != folio_nr_pages(dst))
  {
    ret = -EAGAIN;
    goto out_rcu;
  }

  registry = cache_ext_ds_registry_from_folio(src);
  /* List helpers currently resolve the policy registry through nodeinfo[0].
   * Do not pretend a different per-node registry lock protects those lists.
   */
  if (registry != cache_ext_ds_registry_from_memcg(folio_memcg(src)))
  {
    ret = -EAGAIN;
    goto out_rcu;
  }
  write_lock_irqsave(&registry->lock, flags);
  /* Detach may have cleared the entry before we acquired the lock. */
  if (READ_ONCE(src->cache_ext_node) != node)
  {
    ret = READ_ONCE(src->cache_ext_node) ? -EAGAIN : 0;
    goto out_unlock;
  }
  if (READ_ONCE(node->folio) != src ||
      cache_ext_list_node_removed(node) || cache_ext_list_node_freed(node) ||
      cache_ext_list_node_migrating(node) || atomic_read(&node->pin_count))
  {
    ret = -EAGAIN;
    goto out_unlock;
  }

  /* A legacy policy handoff can pop an admitted node and carry a raw folio
   * handle before pushing it back. Do not rebind that unlinked node. This
   * does not turn the legacy raw-handle API into a lifetime-owning API.
   */
  if ((atomic_read(&node->state) & CACHE_EXT_NODE_EVER_ADMITTED) &&
      list_empty(&node->node))
  {
    ret = -EAGAIN;
    goto out_unlock;
  }

  atomic_or(CACHE_EXT_NODE_MIGRATING, &node->state);
  /* Node-only reservation against deletion/detach while locks are dropped.
   * Ordinary pins are now blocked; no source folio reference is acquired.
   */
  atomic_inc(&node->pin_count);
  migration->node = node;
  migration->registry = registry;
out_unlock:
  write_unlock_irqrestore(&registry->lock, flags);
out_rcu:
  rcu_read_unlock();
  return ret;
}

void cache_ext_migration_end(struct folio *src, struct folio *dst,
                            struct cache_ext_migration *migration,
                            bool success)
{
  struct cache_ext_list_node *node = migration->node;
  struct cache_ext_ds_registry *registry = migration->registry;
  unsigned long flags;

  if (!node)
    return;

  write_lock_irqsave(&registry->lock, flags);
  /* Removal/detach wins: never republish a retired policy's node. The
   * reservation keeps the object alive even if it has been unlinked.
   */
  if (success && !cache_ext_list_node_removed(node) &&
      !cache_ext_list_node_freed(node))
  {
    WRITE_ONCE(src->cache_ext_node, NULL);
    WRITE_ONCE(node->folio, dst);
    smp_store_release(&dst->cache_ext_node, node);
    /* Same registry, node, queue position, metadata and ready_generation.
     * No folio_added/folios_evicted hook: migration is NOT an eviction.
     */
  }
  atomic_andnot(CACHE_EXT_NODE_MIGRATING, &node->state);
  /* Unlike ordinary unpin, this must NOT put either folio. Native migration
   * owns their references. Release under the lock to serialize with teardown.
   */
  if (atomic_dec_and_test(&node->pin_count) &&
      cache_ext_list_node_removed(node) &&
      cache_ext_list_node_try_mark_freed(node))
    kfree_rcu(node, rcu);
  write_unlock_irqrestore(&registry->lock, flags);
  migration->node = NULL;
  migration->registry = NULL;
}

static inline struct cache_ext_list_node*
cache_ext_folio_to_node_fast(struct folio* folio)
{
  struct cache_ext_list_node* node;

  if (!folio)
    return NULL;

  node = READ_ONCE(folio->cache_ext_node);
  if (!node || cache_ext_list_node_removed(node) ||
      cache_ext_list_node_freed(node) || READ_ONCE(node->folio) != folio)
    return NULL;

  return node;
}

static inline bool
cache_ext_list_node_consume_reclaim_deferred(struct mem_cgroup* memcg,
                                             struct cache_ext_list_node* node)
{
  struct folio* folio;
  bool still_deferred;
  bool has_reclaim_deferred = cache_ext_list_node_reclaim_deferred(node);
  bool has_recent_deferred = cache_ext_list_node_recent_deferred(node);
  unsigned long nr_pages;

  if (!has_reclaim_deferred && !has_recent_deferred)
    return false;

  if (has_reclaim_deferred)
  {
    cache_ext_list_node_clear_reclaim_deferred(node);
    cache_ext_list_node_clear_recent_deferred(node);
  }
  else
  {
    cache_ext_list_node_clear_recent_deferred(node);
  }

  folio = READ_ONCE(node->folio);
  if (!folio || cache_ext_list_node_removed(node) ||
      cache_ext_list_node_freed(node))
    return false;

  nr_pages = folio_nr_pages(folio);

  if (has_reclaim_deferred)
  {
    still_deferred = folio_test_dirty(folio) || folio_test_writeback(folio);

    if (still_deferred)
    {
      atomic64_add(nr_pages, &memcg->cache_ext_reclaim_stats[
                                 CACHE_EXT_RECLAIM_deferred_still_dirty_pages]);
      cache_ext_list_node_mark_recent_deferred(node);
    }
    else
    {
      atomic64_add(nr_pages, &memcg->cache_ext_reclaim_stats[
                                 CACHE_EXT_RECLAIM_deferred_clean_pages]);
    }

    return still_deferred;
  }

  if (has_recent_deferred &&
      (folio_test_dirty(folio) || folio_test_writeback(folio)))
  {
    atomic64_add(nr_pages, &memcg->cache_ext_reclaim_stats[
                               CACHE_EXT_RECLAIM_deferred_revisit_still_dirty_pages]);
    return true;
  }

  return false;
}

int __cache_ext_list_add_impl(struct cache_ext_list* list, struct folio* folio,
                              bool tail)
{
  unsigned long reg_flags;
  struct cache_ext_list_node* node;

  if (!list || !folio)
    return -EINVAL;

  reg_flags = cache_ext_ds_registry_write_lock(folio);
  if (list->retired)
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -ESTALE;
  }
  node = cache_ext_folio_to_node_fast(folio);
  if (!node)
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -ESTALE;
  }

  if (!list_empty(&node->node))
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -EEXIST;
  }

  if (tail)
    list_add_tail(&node->node, &list->head);
  else
    list_add(&node->node, &list->head);

  atomic_or(CACHE_EXT_NODE_EVER_ADMITTED, &node->state);
  cache_ext_ds_registry_write_unlock(folio, reg_flags);
  return 0;
}

int cache_ext_list_add(struct cache_ext_list* list, struct folio* folio)
{
  return __cache_ext_list_add_impl(list, folio, false);
}

int cache_ext_list_add_tail(struct cache_ext_list* list, struct folio* folio)
{
  return __cache_ext_list_add_impl(list, folio, true);
}

/* Generation-aware admission is one transaction: no policy callback can see
 * the new list entry before its metadata is initialized. A temporarily sampled
 * (unlinked) node is already admitted and must not be initialized a second time.
 * The caller reserves its policy count before this call, rolling back on error.
 */
__bpf_kfunc int bpf_cache_ext_list_admit_tail(u64 list_id, struct folio* folio,
                                            u64 generation, u64 metadata0,
                                            u64 metadata1)
{
  struct cache_ext_ds_registry* registry;
  struct cache_ext_list* list;
  struct cache_ext_list* target = NULL;
  struct cache_ext_list_node* node;
  unsigned long flags;
  int ret = 0;

  if (!folio || !generation || !folio_memcg(folio))
    return -EINVAL;
  registry = cache_ext_ds_registry_from_folio(folio);
  write_lock_irqsave(&registry->lock, flags);
  if (registry->generation != generation)
  {
    ret = -ESTALE;
    goto out;
  }
  /* Resolve the opaque list handle under the same lock as the mutation. */
  hash_for_each_possible(registry->ds_hash, list, h_node, list_id)
  {
    if ((u64)list == list_id)
    {
      target = list;
      break;
    }
  }
  if (!target)
  {
    ret = -ENOENT;
    goto out;
  }
  node = cache_ext_folio_to_node_fast(folio);
  if (!node)
  {
    ret = -ESTALE;
    goto out;
  }
  /* Preserve all existing-state guards, without diagnostic classification. */
  if (!list_empty(&node->node) || READ_ONCE(node->ready_generation) ||
      (atomic_read(&node->state) & CACHE_EXT_NODE_EVER_ADMITTED))
  {
    ret = -EEXIST;
    goto out;
  }
  node->metadata[0] = metadata0;
  node->metadata[1] = metadata1;
  list_add_tail(&node->node, &target->head);
  /* Retain the legacy bit for policies still using the old admission API. */
  atomic_or(CACHE_EXT_NODE_EVER_ADMITTED, &node->state);
  smp_store_release(&node->ready_generation, generation);
out:
  write_unlock_irqrestore(&registry->lock, flags);
  return ret;
}

int cache_ext_list_move(struct cache_ext_list* list, struct folio* folio,
                        bool tail)
{
  unsigned long reg_flags;
  struct cache_ext_list_node* node;

  if (!list || !folio)
    return -1;

  reg_flags = cache_ext_ds_registry_write_lock(folio);
  if (list->retired)
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -ESTALE;
  }
  node = cache_ext_folio_to_node_fast(folio);
  if (!node)
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -1;
  }

  if (list_empty(&node->node))
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -1;
  }

  if (tail)
    list_move_tail(&node->node, &list->head);
  else
    list_move(&node->node, &list->head);

  cache_ext_ds_registry_write_unlock(folio, reg_flags);
  return 0;
}

int cache_ext_list_del(struct folio* folio)
{
  unsigned long reg_flags;
  struct cache_ext_list_node* node;

  if (!folio)
    return -ENOENT;

  reg_flags = cache_ext_ds_registry_write_lock(folio);

  node = cache_ext_folio_to_node_fast(folio);
  if (!node)
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -ENOENT;
  }

  if (list_empty(&node->node))
  {
    cache_ext_ds_registry_write_unlock(folio, reg_flags);
    return -1;
  }

  list_del_init(&node->node);

  cache_ext_ds_registry_write_unlock(folio, reg_flags);
  return 0;
}

struct folio* cache_ext_list_pop(struct cache_ext_list* list, bool tail)
{
  unsigned long flags;
  struct cache_ext_list_node* node;
  struct folio* folio = NULL;

  if (!list || !list->registry)
    return NULL;

  write_lock_irqsave(&list->registry->lock, flags);
  if (list->retired || list_empty(&list->head))
  {
    write_unlock_irqrestore(&list->registry->lock, flags);
    return NULL;
  }

  if (tail)
    node = list_last_entry(&list->head, struct cache_ext_list_node, node);
  else
    node = list_first_entry(&list->head, struct cache_ext_list_node, node);

  if (cache_ext_list_node_migrating(node))
  {
    write_unlock_irqrestore(&list->registry->lock, flags);
    return NULL;
  }

  list_del_init(&node->node);
  folio = node->folio;
  write_unlock_irqrestore(&list->registry->lock, flags);

  return folio;
}

enum cache_ext_iter_callback_ret
{
  CACHE_EXT_CONTINUE_ITER = 0,
  CACHE_EXT_STOP_ITER = 1,
  CACHE_EXT_EVICT_NODE = 2,
  CACHE_EXT_RETRY_LATER = 3,
};

enum cache_ext_iter_ret
{
  CACHE_EXT_DONE_ITER = 0,
  CACHE_EXT_MAX_ITER_REACHED = 8,
  CACHE_EXT_EVICT_ARRAY_FILLED = 9,
};

static bool cache_ext_evict_ctx_full(struct cache_ext_eviction_ctx* ctx)
{
  if (!ctx)
    return false;

  return ctx->nr_folios_to_evict >= ctx->request_nr_folios_to_evict ||
         ctx->nr_folios_to_evict >= ARRAY_SIZE(ctx->folios_to_evict);
}

int cache_ext_list_iterate(struct mem_cgroup* memcg,
                           struct cache_ext_list* list, void* iter_fn,
                           struct cache_ext_eviction_ctx* ctx)
{
  uint64_t ret = CACHE_EXT_DONE_ITER, cb_ret, iter = 0;
  uint64_t max_iter = 4096;
  struct cache_ext_list_node* node;
  bpf_callback_t bpf_iter_fn = (bpf_callback_t)iter_fn;

  if (cache_ext_evict_ctx_full(ctx))
    return CACHE_EXT_EVICT_ARRAY_FILLED;

  unsigned long flags;
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  read_lock_irqsave(&registry->lock, flags);

  if (list->retired)
  {
    read_unlock_irqrestore(&registry->lock, flags);
    return -ESTALE;
  }

  list_for_each_entry(node, &list->head, node)
  {
    if (iter > max_iter)
    {
      ret = CACHE_EXT_MAX_ITER_REACHED;
      break;
    }

    if (cache_ext_list_node_migrating(node))
    {
      iter++;
      continue;
    }

    // TODO: Ensure that we don't let the callback use any of the list
    // helpers, or we will have a deadlock.
    cb_ret = bpf_iter_fn((u64)iter, (u64)node, (u64)0, (u64)0, (u64)0);
    iter++;

    if (cb_ret == CACHE_EXT_CONTINUE_ITER)
    {
      continue;
    }
    else if (cb_ret == CACHE_EXT_RETRY_LATER)
    {
      continue;
    }
    else if (cb_ret == CACHE_EXT_STOP_ITER)
    {
      ret = CACHE_EXT_DONE_ITER;
      break;
    }
    else if (cb_ret == CACHE_EXT_EVICT_NODE)
    {
      if (!ctx)
      {
        pr_warn("cache_ext: Evict requested but ctx is NULL\n");
        ret = -1;
        break;
      }
      if (!cache_ext_list_node_try_pin(node))
        continue;
      ctx->folios_to_evict[ctx->nr_folios_to_evict] = node->folio;
      ctx->nodes_to_evict[ctx->nr_folios_to_evict] = node;
      ctx->nr_folios_to_evict++;

      if (cache_ext_evict_ctx_full(ctx))
      {
        ret = CACHE_EXT_EVICT_ARRAY_FILLED;
        break;
      }
    }
    else
    {
      pr_warn("cache_ext: Unknown iterate return code\n");
      break;
    }
  }

  read_unlock_irqrestore(&registry->lock, flags);
  return ret;
}

enum cache_ext_iterate_mode
{
  CACHE_EXT_ITERATE_SKIP = 0,
  CACHE_EXT_ITERATE_HEAD,
  CACHE_EXT_ITERATE_TAIL,
  CACHE_EXT_ITERATE_MAX,
};

enum cache_ext_iterate_list
{
  CACHE_EXT_ITERATE_SELF = 0,
};

struct cache_ext_iterate_opts
{
  // Options for CACHE_EXT_CONTINUE_ITER nodes
  u64 continue_list;
  u64 continue_mode;

  // Options for CACHE_EXT_EVICT_NODE nodes
  u64 evict_list;
  u64 evict_mode;

  // Options for CACHE_EXT_RETRY_LATER nodes
  u64 retry_list;
  u64 retry_mode;

  // Options for deferred dirty/writeback nodes
  u64 deferred_list;
  u64 deferred_mode;

  // Output
  u64 nr_folios_continue;
  u64 nr_folios_evict;
  u64 nr_folios_retry;
  u64 nr_folios_deferred;
};

static bool cache_ext_validate_iterate_opts(struct cache_ext_iterate_opts* opts)
{
  if (opts->continue_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->evict_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->retry_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->deferred_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->continue_list != CACHE_EXT_ITERATE_SELF &&
      opts->continue_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  if (opts->evict_list != CACHE_EXT_ITERATE_SELF &&
      opts->evict_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  if (opts->retry_list != CACHE_EXT_ITERATE_SELF &&
      opts->retry_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  if (opts->deferred_list != CACHE_EXT_ITERATE_SELF &&
      opts->deferred_mode == CACHE_EXT_ITERATE_SKIP)
    return false;
  return true;
}

int cache_ext_list_iterate_extended(struct mem_cgroup* memcg,
                                    struct cache_ext_list* list, void* iter_fn,
                                    struct cache_ext_iterate_opts* opts,
                                    struct cache_ext_eviction_ctx* ctx)
{
  uint64_t ret = CACHE_EXT_DONE_ITER, cb_ret, iter = 0;
  uint64_t max_iter = 4096;
  struct cache_ext_list_node *node, *node2, *stop_node;
  bpf_callback_t bpf_iter_fn = (bpf_callback_t)iter_fn;
  struct cache_ext_list *continue_list, *evict_list, *retry_list, *deferred_list;

  if (!cache_ext_validate_iterate_opts(opts))
    return -1;

  if (cache_ext_evict_ctx_full(ctx))
    return CACHE_EXT_EVICT_ARRAY_FILLED;

  // TODO: pass this from caller
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);

  if (opts->continue_list != CACHE_EXT_ITERATE_SELF)
  {
    continue_list = cache_ext_ds_registry_get(registry, opts->continue_list);
    if (!continue_list)
      return -1;
  }
  else
  {
    continue_list = list;
  }

  if (opts->evict_list != CACHE_EXT_ITERATE_SELF)
  {
    evict_list = cache_ext_ds_registry_get(registry, opts->evict_list);
    if (!evict_list)
      return -1;
  }
  else
  {
    evict_list = list;
  }

  if (opts->retry_list != CACHE_EXT_ITERATE_SELF)
  {
    retry_list = cache_ext_ds_registry_get(registry, opts->retry_list);
    if (!retry_list)
      return -1;
  }
  else
  {
    retry_list = list;
  }

  if (opts->deferred_list != CACHE_EXT_ITERATE_SELF)
  {
    deferred_list = cache_ext_ds_registry_get(registry, opts->deferred_list);
    if (!deferred_list)
      return -1;
  }
  else
  {
    deferred_list = list;
  }

  unsigned long flags;
  if (opts->continue_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->evict_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->retry_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->deferred_mode == CACHE_EXT_ITERATE_SKIP)
    read_lock_irqsave(&registry->lock, flags);
  else
    write_lock_irqsave(&registry->lock, flags);

  if (list->retired || continue_list->retired || evict_list->retired ||
      retry_list->retired || deferred_list->retired)
  {
    ret = -ESTALE;
    goto unlock;
  }
  if (list_empty(&list->head))
    goto unlock;

  /*
   * Bound this invocation to the nodes that were present when iteration
   * started.  The callback result may move each visited node to the tail of
   * this same list.  list_for_each_entry_safe() remembers the next node before
   * that move, so without an explicit boundary it can wrap around and visit
   * already processed nodes again.  Process the original tail once, including
   * its requested move/pin, then stop.
   */
  stop_node = list_last_entry(&list->head, struct cache_ext_list_node, node);

  list_for_each_entry_safe(node, node2, &list->head, node)
  {
    bool reached_stop = node == stop_node;

    if (iter > max_iter)
    {
      ret = CACHE_EXT_MAX_ITER_REACHED;
      break;
    }

    /* Before deferred processing too: that path dereferences node->folio.
     * Do not rotate or change metadata for a migration-in-progress node.
     */
    if (cache_ext_list_node_migrating(node))
    {
      iter++;
      if (reached_stop)
        break;
      continue;
    }

    if (cache_ext_list_node_consume_reclaim_deferred(memcg, node))
    {
      if (opts->deferred_mode == CACHE_EXT_ITERATE_HEAD)
        list_move(&node->node, &deferred_list->head);
      else if (opts->deferred_mode == CACHE_EXT_ITERATE_TAIL)
        list_move_tail(&node->node, &deferred_list->head);

      opts->nr_folios_deferred++;
      iter++;
      if (reached_stop)
        break;
      continue;
    }

    // TODO: Ensure that we don't let the callback use any of the list
    // helpers, or we will have a deadlock.
    cb_ret = bpf_iter_fn((u64)iter, (u64)node, (u64)0, (u64)0, (u64)0);
    iter++;

    if (cb_ret == CACHE_EXT_CONTINUE_ITER)
    {
      if (opts->continue_mode == CACHE_EXT_ITERATE_HEAD)
        list_move(&node->node, &continue_list->head);
      else if (opts->continue_mode == CACHE_EXT_ITERATE_TAIL)
        list_move_tail(&node->node, &continue_list->head);

      opts->nr_folios_continue++;

      if (reached_stop)
        break;
      continue;
    }
    else if (cb_ret == CACHE_EXT_RETRY_LATER)
    {
      if (opts->retry_mode == CACHE_EXT_ITERATE_HEAD)
        list_move(&node->node, &retry_list->head);
      else if (opts->retry_mode == CACHE_EXT_ITERATE_TAIL)
        list_move_tail(&node->node, &retry_list->head);

      opts->nr_folios_retry++;

      if (reached_stop)
        break;
      continue;
    }
    else if (cb_ret == CACHE_EXT_STOP_ITER)
    {
      ret = CACHE_EXT_DONE_ITER;
      break;
    }
    else if (cb_ret == CACHE_EXT_EVICT_NODE)
    {
      if (!cache_ext_list_node_try_pin(node))
      {
        if (reached_stop)
          break;
        continue;
      }
      ctx->folios_to_evict[ctx->nr_folios_to_evict] = node->folio;
      ctx->nodes_to_evict[ctx->nr_folios_to_evict] = node;
      ctx->nr_folios_to_evict++;

      if (opts->evict_mode == CACHE_EXT_ITERATE_HEAD)
        list_move(&node->node, &evict_list->head);
      else if (opts->evict_mode == CACHE_EXT_ITERATE_TAIL)
        list_move_tail(&node->node, &evict_list->head);

      opts->nr_folios_evict++;

      if (cache_ext_evict_ctx_full(ctx))
      {
        ret = CACHE_EXT_EVICT_ARRAY_FILLED;
        break;
      }

      if (reached_stop)
        break;
    }
    else
    {
      pr_warn("cache_ext: Unknown iterate return code\n");
      break;
    }
  }

unlock:
  if (opts->continue_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->evict_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->retry_mode == CACHE_EXT_ITERATE_SKIP &&
      opts->deferred_mode == CACHE_EXT_ITERATE_SKIP)
    read_unlock_irqrestore(&registry->lock, flags);
  else
    write_unlock_irqrestore(&registry->lock, flags);

  return ret;
}

/*
 * Free the list.
 */
int cache_ext_list_free(struct cache_ext_list* list)
{
  struct cache_ext_list_node *node, *tmp;

  /* registry write lock held. Unpublish before deferred release; a helper
   * that resolved this handle earlier must observe retired under the lock.
   */
  list->retired = true;
  spin_lock(&cache_ext_live_lists_lock);
  hash_del(&list->global_node);
  spin_unlock(&cache_ext_live_lists_lock);
  list_for_each_entry_safe(node, tmp, &list->head, node)
  {
    list_del_init(&node->node);
  }

  call_srcu(&cache_ext_srcu, &list->retire, cache_ext_list_release);
  return 0;
}

// BPF API

/* These kfuncs are called from cache_ext_ops callbacks.  Their native hook
 * holds cache_ext_srcu across the entire BPF callback; attach initialization
 * is serialized against detach by cache_ext_sem.  Avoid nesting SRCU on every
 * policy list operation in the hot path.
 */
__bpf_kfunc int bpf_cache_ext_list_add(u64 list, struct folio* folio)
{
  struct cache_ext_list* list_ptr;

  if (!folio)
    return -EINVAL;
  list_ptr = cache_ext_ds_registry_get(
      cache_ext_ds_registry_from_folio(folio), list);
  if (!list_ptr)
    return -ENOENT;

  return cache_ext_list_add(list_ptr, folio);
};

__bpf_kfunc int bpf_cache_ext_list_add_tail(u64 list, struct folio* folio)
{
  struct cache_ext_list* list_ptr;

  if (!folio)
    return -EINVAL;
  list_ptr = cache_ext_ds_registry_get(
      cache_ext_ds_registry_from_folio(folio), list);
  if (!list_ptr)
    return -ENOENT;

  return cache_ext_list_add_tail(list_ptr, folio);
};

__bpf_kfunc int bpf_cache_ext_list_move(u64 list, struct folio* folio, bool tail)
{
  struct cache_ext_list* list_ptr;

  if (!folio)
    return -1;
  list_ptr = cache_ext_ds_registry_get(
      cache_ext_ds_registry_from_folio(folio), list);
  if (!list_ptr)
    return -1;

  return cache_ext_list_move(list_ptr, folio, tail);
};

__bpf_kfunc int bpf_cache_ext_list_del(struct folio* folio)
{
  return cache_ext_list_del(folio);
};

__bpf_kfunc struct folio* bpf_cache_ext_list_pop(u64 list, bool tail)
{
  struct cache_ext_list* list_ptr = cache_ext_list_lookup_handle(list);
  if (!list_ptr)
    return NULL;

  return cache_ext_list_pop(list_ptr, tail);
};

__bpf_kfunc int bpf_cache_ext_list_iterate(
    struct mem_cgroup* memcg, u64 list,
    int(iter_fn)(int idx, struct cache_ext_list_node* node),
    struct cache_ext_eviction_ctx* ctx)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  struct cache_ext_list* list_ptr = cache_ext_ds_registry_get(registry, list);
  if (!list_ptr)
    return -1;

  return cache_ext_list_iterate(memcg, list_ptr, (void*)iter_fn, ctx);
};

__bpf_kfunc int bpf_cache_ext_list_iterate_scan(
    struct mem_cgroup* memcg, u64 list,
    int(iter_fn)(int idx, struct cache_ext_list_node* node))
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  struct cache_ext_list* list_ptr = cache_ext_ds_registry_get(registry, list);
  if (!list_ptr)
    return -1;

  return cache_ext_list_iterate(memcg, list_ptr, (void*)iter_fn, NULL);
};

__bpf_kfunc int bpf_cache_ext_list_iterate_extended(
    struct mem_cgroup* memcg, u64 list,
    int(iter_fn)(int idx, struct cache_ext_list_node* node),
    struct cache_ext_iterate_opts* opts,
    struct cache_ext_eviction_ctx* ctx)
{
  if (!opts)
    return -1;

  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  struct cache_ext_list* list_ptr = cache_ext_ds_registry_get(registry, list);
  if (!list_ptr)
    return -1;

  return cache_ext_list_iterate_extended(memcg, list_ptr, (void*)iter_fn, opts, ctx);
};

#define MAX_SAMPLE_FOLIOS 2048
DEFINE_PER_CPU(struct cache_ext_list_node*, sample_folios[MAX_SAMPLE_FOLIOS]);
DEFINE_PER_CPU(u8, sample_folios_selected[MAX_SAMPLE_FOLIOS]);
DEFINE_PER_CPU(u8, sample_folios_state[MAX_SAMPLE_FOLIOS]);

enum cache_ext_sample_node_state
{
  CACHE_EXT_SAMPLE_NODE_SAMPLED = 0,
  CACHE_EXT_SAMPLE_NODE_SELECTED,
  CACHE_EXT_SAMPLE_NODE_DEFERRED,
  CACHE_EXT_SAMPLE_NODE_UNSELECTABLE,
};

void __putback_list_nodes(struct cache_ext_list* list, struct cache_ext_list_node** sample_folios_arr, int size)
{
  if (list->retired)
    return;
  for (int i = 0; i < size; i++)
  {
    struct cache_ext_list_node* node = sample_folios_arr[i];
    if (!node)
      continue;

    if (cache_ext_list_node_removed(node))
      continue;

    // HACK: Check if either left or right pointer is poisoned
    if (node->node.next == LIST_POISON1 ||
        node->node.next == LIST_POISON2 ||
        node->node.prev == LIST_POISON1 ||
        node->node.prev == LIST_POISON2)
    {
      pr_warn("cache_ext: folio removed from page cache while isolated by sampling\n");
      cache_ext_list_node_mark_removed(node);
      continue;
    }

    if (list_empty(&node->node))
      list_add_tail(&node->node, &list->head);
  }
}

static struct cache_ext_list*
cache_ext_sample_target_list(struct cache_ext_list* src,
                             struct cache_ext_list* sampled,
                             struct cache_ext_list* evict,
                             struct cache_ext_list* deferred,
                             u8 state)
{
  if (state == CACHE_EXT_SAMPLE_NODE_SELECTED)
    return evict ?: src;
  if (state == CACHE_EXT_SAMPLE_NODE_DEFERRED)
    return deferred ?: src;
  return sampled ?: src;
}

static u64 cache_ext_sample_target_mode(struct cache_ext_sample_opts* opts,
                                        u8 state)
{
  if (state == CACHE_EXT_SAMPLE_NODE_SELECTED)
    return opts->evict_mode;
  if (state == CACHE_EXT_SAMPLE_NODE_DEFERRED)
    return opts->deferred_mode;
  return opts->sampled_mode;
}

static void __putback_sample_nodes_extended(
    struct cache_ext_list* src_list,
    struct cache_ext_list* sampled_list,
    struct cache_ext_list* evict_list,
    struct cache_ext_list* deferred_list,
    struct cache_ext_list_node** sample_folios_arr,
    u8* sample_state_arr,
    int size,
    struct cache_ext_sample_opts* opts)
{
  for (int i = 0; i < size; i++)
  {
    struct cache_ext_list_node* node = sample_folios_arr[i];
    struct cache_ext_list* target_list;
    u64 mode;

    if (!node)
      continue;

    if (cache_ext_list_node_removed(node))
      continue;

    // HACK: Check if either left or right pointer is poisoned
    if (node->node.next == LIST_POISON1 ||
        node->node.next == LIST_POISON2 ||
        node->node.prev == LIST_POISON1 ||
        node->node.prev == LIST_POISON2)
    {
      pr_warn("cache_ext: folio removed from page cache while isolated by sampling\n");
      cache_ext_list_node_mark_removed(node);
      continue;
    }

    if (!list_empty(&node->node))
      continue;

    target_list = cache_ext_sample_target_list(src_list, sampled_list,
                                               evict_list, deferred_list,
                                               sample_state_arr[i]);
    mode = cache_ext_sample_target_mode(opts, sample_state_arr[i]);

    if (target_list->retired)
      continue;

    if (mode == CACHE_EXT_ITERATE_HEAD)
      list_add(&node->node, &target_list->head);
    else
      list_add_tail(&node->node, &target_list->head);
  }
}

void __unpin_sample_nodes(struct cache_ext_list_node** sample_folios_arr,
                          u8* selected_arr, int size)
{
  for (int i = 0; i < size; i++)
  {
    if (!sample_folios_arr[i])
      continue;
    /*
     * Selected victim nodes hand their sample pin to the reclaim path through
     * ctx->nodes_to_evict[].  vmscan will validate and unpin them after
     * isolate/reclaim.  Non-victims release their sample pin here.
     */
    if (!selected_arr || !selected_arr[i])
      cache_ext_list_node_unpin(sample_folios_arr[i]);
    sample_folios_arr[i] = NULL;
    if (selected_arr)
      selected_arr[i] = 0;
  }
}

static bool cache_ext_validate_sample_opts(struct cache_ext_sample_opts* opts)
{
  if (!opts || !opts->sample_size)
    return false;

  if (opts->sampled_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->evict_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->deferred_mode >= CACHE_EXT_ITERATE_MAX)
    return false;

  if (opts->sampled_list != CACHE_EXT_ITERATE_SELF &&
      opts->sampled_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  if (opts->evict_list != CACHE_EXT_ITERATE_SELF &&
      opts->evict_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  if (opts->deferred_list != CACHE_EXT_ITERATE_SELF &&
      opts->deferred_mode == CACHE_EXT_ITERATE_SKIP)
    return false;

  return true;
}

int __bpf_cache_ext_list_sample_extended(struct mem_cgroup* memcg, u64 list,
                                         s64(score_fn)(struct cache_ext_list_node* a),
                                         struct cache_ext_sample_opts* opts,
                                         struct cache_ext_eviction_ctx* ctx)
{
  // Select the first select_size elements with the lowest score out of
  // sample_size elements in the given list.
  if (!ctx || !cache_ext_validate_sample_opts(opts))
  {
    pr_err("cache_ext: invalid sample ctx or opts\n");
    return -1;
  }

  int sample_size = opts->sample_size;
  int num_folios_to_sample = ctx->request_nr_folios_to_evict * sample_size;
  if (num_folios_to_sample > MAX_SAMPLE_FOLIOS)
  {
    pr_warn("cache_ext: num_folios_to_sample is too large\n");
    return -1;
  }
  int sample_folios_size = 0;
  struct cache_ext_list_node** sample_folios_arr = this_cpu_ptr(sample_folios);
  u8* selected_arr = this_cpu_ptr(sample_folios_selected);
  u8* sample_state_arr = this_cpu_ptr(sample_folios_state);

  unsigned long flags;
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  struct cache_ext_list* list_ptr = cache_ext_ds_registry_get(registry, list);
  struct cache_ext_list *sampled_list = list_ptr, *evict_list = list_ptr,
                        *deferred_list = list_ptr;
  if (!list_ptr)
  {
    pr_err("cache_ext: list is NULL\n");
    return -1;
  }
  if (opts->sampled_list != CACHE_EXT_ITERATE_SELF)
  {
    sampled_list = cache_ext_ds_registry_get(registry, opts->sampled_list);
    if (!sampled_list)
      return -1;
  }
  if (opts->evict_list != CACHE_EXT_ITERATE_SELF)
  {
    evict_list = cache_ext_ds_registry_get(registry, opts->evict_list);
    if (!evict_list)
      return -1;
  }
  if (opts->deferred_list != CACHE_EXT_ITERATE_SELF)
  {
    deferred_list = cache_ext_ds_registry_get(registry, opts->deferred_list);
    if (!deferred_list)
      return -1;
  }

  write_lock_irqsave(&registry->lock, flags);

  if (list_ptr->retired || sampled_list->retired || evict_list->retired ||
      deferred_list->retired)
  {
    write_unlock_irqrestore(&registry->lock, flags);
    return -ESTALE;
  }

  // Optimization: Snip the front of the list and select the pages without
  // holding the lock.
  for (int attempts = 0; sample_folios_size < num_folios_to_sample &&
                       attempts < num_folios_to_sample * 2; attempts++)
  {
    if (list_empty(&list_ptr->head))
    {
      pr_warn("cache_ext: ran out of folios to sample\n");
      __putback_list_nodes(list_ptr, sample_folios_arr, sample_folios_size);
      write_unlock_irqrestore(&registry->lock, flags);
      __unpin_sample_nodes(sample_folios_arr, selected_arr,
                           sample_folios_size);
      return -1;
    }
    struct cache_ext_list_node* node = list_first_entry(
        &list_ptr->head, struct cache_ext_list_node, node);
    /* Leave its policy position untouched while migration owns the binding.
     * Score any samples already obtained; do not repeatedly retry this head.
     */
    if (cache_ext_list_node_migrating(node))
      break;
    if (!cache_ext_list_node_try_pin(node))
    {
      list_move_tail(&node->node, &list_ptr->head);
      continue;
    }
    sample_folios_arr[sample_folios_size] = node;
    selected_arr[sample_folios_size] = 0;
    sample_state_arr[sample_folios_size] = CACHE_EXT_SAMPLE_NODE_SAMPLED;
    sample_folios_size++;
    // if (node->node.next == NULL || node->node.prev == NULL) {
    // 	pr_warn("cache_ext: node->node.next or node->node.prev is NULL\n");
    // }
    list_del_init(&node->node);
  }

  write_unlock_irqrestore(&registry->lock, flags);

  // 1. For every n elements, evict the one with the min score
  ctx->nr_folios_to_evict = 0;
  int sample_folios_idx = 0;
  int nr_selectable = sample_folios_size / sample_size;
  if (nr_selectable > ctx->request_nr_folios_to_evict)
    nr_selectable = ctx->request_nr_folios_to_evict;
  for (int i = 0; i < nr_selectable; i++)
  {
    int min_idx = sample_folios_idx;
    struct cache_ext_list_node* min_node = sample_folios_arr[sample_folios_idx];
    s64 min_score;

    if (cache_ext_list_node_removed(min_node))
    {
      min_score = S64_MAX;
      sample_state_arr[min_idx] = CACHE_EXT_SAMPLE_NODE_UNSELECTABLE;
      opts->nr_folios_unselectable++;
    }
    else if (cache_ext_list_node_consume_reclaim_deferred(memcg, min_node))
    {
      min_score = S64_MAX;
      sample_state_arr[min_idx] = CACHE_EXT_SAMPLE_NODE_DEFERRED;
      opts->nr_folios_deferred++;
    }
    else
    {
      min_score = score_fn(min_node);
      if (min_score == S64_MAX)
      {
        sample_state_arr[min_idx] = CACHE_EXT_SAMPLE_NODE_UNSELECTABLE;
        opts->nr_folios_unselectable++;
      }
    }

    sample_folios_idx++;

    // if (!min_node) {
    // 	pr_warn("cache_ext: min_node is NULL, ran out of folios to evict\n");
    // 	break;
    // }

    for (int j = 1; j < sample_size; j++)
    {
      struct cache_ext_list_node* curr_node = sample_folios_arr[sample_folios_idx];
      s64 curr_score;
      int curr_idx = sample_folios_idx;

      if (cache_ext_list_node_removed(curr_node))
      {
        curr_score = S64_MAX;
        sample_state_arr[curr_idx] = CACHE_EXT_SAMPLE_NODE_UNSELECTABLE;
        opts->nr_folios_unselectable++;
      }
      else if (cache_ext_list_node_consume_reclaim_deferred(memcg, curr_node))
      {
        curr_score = S64_MAX;
        sample_state_arr[curr_idx] = CACHE_EXT_SAMPLE_NODE_DEFERRED;
        opts->nr_folios_deferred++;
      }
      else
      {
        curr_score = score_fn(curr_node);
        if (curr_score == S64_MAX)
        {
          sample_state_arr[curr_idx] = CACHE_EXT_SAMPLE_NODE_UNSELECTABLE;
          opts->nr_folios_unselectable++;
        }
      }

      sample_folios_idx++;
      if (curr_score < min_score)
      {
        min_score = curr_score;
        min_node = curr_node;
        min_idx = sample_folios_idx - 1;
      }
    }
    if (!cache_ext_list_node_removed(min_node) && min_score != S64_MAX)
    {
      /*
       * min_node is already pinned by the sampling phase.  Transfer that
       * sample pin to the reclaim path instead of taking a second pin here.
       */
      ctx->folios_to_evict[ctx->nr_folios_to_evict] = min_node->folio;
      ctx->scores[ctx->nr_folios_to_evict] = min_score;
      ctx->nodes_to_evict[ctx->nr_folios_to_evict] = min_node;
      selected_arr[min_idx] = 1;
      sample_state_arr[min_idx] = CACHE_EXT_SAMPLE_NODE_SELECTED;
      opts->nr_folios_evicted++;
      ctx->nr_folios_to_evict++;

      if (cache_ext_evict_ctx_full(ctx))
        break;
    }
  }
  opts->nr_folios_sampled = sample_folios_size;

  // 2. Put everything to the back of the list.
  write_lock_irqsave(&registry->lock, flags);
  __putback_sample_nodes_extended(list_ptr, sampled_list, evict_list,
                                  deferred_list, sample_folios_arr,
                                  sample_state_arr, sample_folios_size, opts);
  write_unlock_irqrestore(&registry->lock, flags);
  __unpin_sample_nodes(sample_folios_arr, selected_arr, sample_folios_size);

  return 0;
}

int __bpf_cache_ext_list_sample(struct mem_cgroup* memcg, u64 list,
                                s64(score_fn)(struct cache_ext_list_node* a),
                                struct sampling_options* opts,
                                struct cache_ext_eviction_ctx* ctx)
{
  if (!opts || !ctx)
  {
    pr_err("cache_ext: invalid sample ctx or opts\n");
    return -1;
  }

  struct cache_ext_sample_opts ext_opts = {
      .sample_size = opts->sample_size,
      .sampled_list = CACHE_EXT_ITERATE_SELF,
      .sampled_mode = CACHE_EXT_ITERATE_TAIL,
      .evict_list = CACHE_EXT_ITERATE_SELF,
      .evict_mode = CACHE_EXT_ITERATE_TAIL,
      .deferred_list = CACHE_EXT_ITERATE_SELF,
      .deferred_mode = CACHE_EXT_ITERATE_TAIL,
  };

  return __bpf_cache_ext_list_sample_extended(memcg, list, score_fn,
                                             &ext_opts, ctx);
}

__bpf_kfunc int
bpf_cache_ext_list_sample(struct mem_cgroup* memcg, u64 list,
                          s64(score_fn)(struct cache_ext_list_node* a),
                          struct sampling_options* opts,
                          struct cache_ext_eviction_ctx* ctx)
{
  scoped_guard(preempt)
  {
    return __bpf_cache_ext_list_sample(memcg, list, score_fn, opts, ctx);
  }
  BUG();
}

__bpf_kfunc int
bpf_cache_ext_list_sample_extended(struct mem_cgroup* memcg, u64 list,
                                   s64(score_fn)(struct cache_ext_list_node* a),
                                   struct cache_ext_sample_opts* opts,
                                   struct cache_ext_eviction_ctx* ctx)
{
  scoped_guard(preempt)
  {
    return __bpf_cache_ext_list_sample_extended(memcg, list, score_fn, opts, ctx);
  }
  BUG();
}

enum cache_ext_list_ops_type
{
  KF_bpf_cache_ext_list_add,
  KF_bpf_cache_ext_list_add_tail,
  KF_bpf_cache_ext_list_del,
  KF_bpf_cache_ext_list_pop,
  KF_bpf_cache_ext_list_iterate_readonly,
  KF_bpf_cache_ext_list_iterate,
  KF_bpf_cache_ext_list_sample,
  KF_bpf_cache_ext_list_move,
  KF_bpf_cache_ext_list_iterate_extended,
  KF_bpf_cache_ext_list_sample_extended,
};

BTF_SET8_START(cache_ext_list_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_list_add)
BTF_ID_FLAGS(func, bpf_cache_ext_list_add_tail)
BTF_ID_FLAGS(func, bpf_cache_ext_list_admit_tail)
BTF_ID_FLAGS(func, bpf_cache_ext_list_del)
BTF_ID_FLAGS(func, bpf_cache_ext_list_pop, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_list_iterate_scan)
BTF_ID_FLAGS(func, bpf_cache_ext_list_iterate)
BTF_ID_FLAGS(func, bpf_cache_ext_list_sample)
BTF_ID_FLAGS(func, bpf_cache_ext_list_move)
BTF_ID_FLAGS(func, bpf_cache_ext_list_iterate_extended)
BTF_ID_FLAGS(func, bpf_cache_ext_list_sample_extended)
BTF_SET8_END(cache_ext_list_ops)

BTF_ID_LIST(cache_ext_list_ops_list)
BTF_ID(func, bpf_cache_ext_list_add)
BTF_ID(func, bpf_cache_ext_list_add_tail)
BTF_ID(func, bpf_cache_ext_list_del)
BTF_ID(func, bpf_cache_ext_list_pop)
BTF_ID(func, bpf_cache_ext_list_iterate_scan)
BTF_ID(func, bpf_cache_ext_list_iterate)
BTF_ID(func, bpf_cache_ext_list_sample)
BTF_ID(func, bpf_cache_ext_list_move)
BTF_ID(func, bpf_cache_ext_list_iterate_extended)
BTF_ID(func, bpf_cache_ext_list_sample_extended)

noinline bool cache_ext_is_callback_calling_kfunc_iterate(u32 btf_id)
{
  return (btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_iterate_readonly] ||
          btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_iterate] ||
          btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_iterate_extended]);
}

noinline bool cache_ext_is_callback_calling_kfunc_sample(u32 btf_id)
{
  return (btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_sample] ||
          btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_sample_extended]);
}

static const struct btf_kfunc_id_set cache_ext_kfunc_set_list_ops = {
    .owner = THIS_MODULE,
    .set = &cache_ext_list_ops,
};

/******************************************************************************
 * DS Registry ****************************************************************
 *****************************************************************************/

void cache_ext_ds_registry_init(struct cache_ext_ds_registry* registry)
{
  hash_init(registry->ds_hash);
  rwlock_init(&registry->lock);
  registry->nr_entries = 0;
  INIT_LIST_HEAD(&registry->all_nodes);
  spin_lock_init(&registry->all_nodes_lock);
  atomic64_set(&registry->nr_nodes, 0);
  registry->generation = 0;
  registry->closing = false;
  RCU_INIT_POINTER(registry->ghost_fifo, NULL);
}

/* Never recycle a generation within a boot, including failed attachments.
 * Saturate rather than wrapping to an earlier identity.
 */
static atomic64_t cache_ext_generation_sequence = ATOMIC64_INIT(0);

int cache_ext_ds_registry_begin_generation(struct mem_cgroup* memcg)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  unsigned long flags;
  s64 previous;
  int ret = 0;

  write_lock_irqsave(&registry->lock, flags);
  if (registry->generation)
  {
    ret = -EBUSY;
    goto out;
  }
  previous = atomic64_fetch_add_unless(&cache_ext_generation_sequence, 1, S64_MAX);
  if (previous == S64_MAX)
  {
    ret = -EOVERFLOW;
    goto out;
  }
  WRITE_ONCE(registry->generation, (u64)previous + 1);
  registry->closing = false;
out:
  write_unlock_irqrestore(&registry->lock, flags);
  return ret;
}

void cache_ext_ds_registry_close(struct mem_cgroup* memcg)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  unsigned long flags;

  write_lock_irqsave(&registry->lock, flags);
  registry->closing = true;
  WRITE_ONCE(registry->generation, 0);
  write_unlock_irqrestore(&registry->lock, flags);
}

struct cache_ext_ds_registry*
cache_ext_ds_registry_from_memcg(struct mem_cgroup* memcg)
{
  return &memcg->nodeinfo[0]->cache_ext_ds_registry;
}

struct cache_ext_list* cache_ext_ds_registry_new_list(struct mem_cgroup* memcg)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  struct cache_ext_list* list = cache_ext_list_alloc();
  if (list == NULL)
  {
    return NULL;
  }
  unsigned long flags;
  write_lock_irqsave(&registry->lock, flags);
  if (registry->closing || registry->nr_entries >= CACHE_EXT_REGISTRY_MAX_ENTRIES)
  {
    write_unlock_irqrestore(&registry->lock, flags);
    kfree(list);
    return NULL;
  }
  list->registry = registry;
  list->owner = memcg;
  css_get(&memcg->css);
  u64 key = (u64)list;
  hash_add(registry->ds_hash, &list->h_node, key);
  spin_lock(&cache_ext_live_lists_lock);
  hash_add(cache_ext_live_lists, &list->global_node, key);
  spin_unlock(&cache_ext_live_lists_lock);
  registry->nr_entries++;
  write_unlock_irqrestore(&registry->lock, flags);

  return list;
}

struct cache_ext_list*
cache_ext_ds_registry_get(struct cache_ext_ds_registry* registry, u64 list_ptr)
{
  unsigned long flags;
  struct cache_ext_list* list;

  read_lock_irqsave(&registry->lock, flags);
  hash_for_each_possible(registry->ds_hash, list, h_node, list_ptr)
  {
    if (list_ptr == (u64)list)
    {
      read_unlock_irqrestore(&registry->lock, flags);
      return list;
    }
  }
  read_unlock_irqrestore(&registry->lock, flags);
  return NULL;
}

struct cache_ext_ds_registry*
cache_ext_ds_registry_from_folio(struct folio* folio)
{
  // Get cgroup from folio
  struct mem_cgroup* memcg = folio_memcg(folio);
  // Get pgdat from folio
  pg_data_t* pgdat = folio_pgdat(folio);
  // Get node cgroup
  struct mem_cgroup_per_node* node_cgroup = memcg->nodeinfo[pgdat->node_id];
  // Get valid folios set from cgroup
  return &node_cgroup->cache_ext_ds_registry;
}

struct cache_ext_ds_registry*
cache_ext_ds_registry_from_mem_cgroup(struct mem_cgroup* memcg)
{
  return &memcg->nodeinfo[0]->cache_ext_ds_registry;
}

unsigned long cache_ext_ds_registry_read_lock(struct folio* folio)
{
  unsigned long flags;
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_folio(folio);
  read_lock_irqsave(&registry->lock, flags);
  return flags;
}

void cache_ext_ds_registry_read_unlock(struct folio* folio, unsigned long flags)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_folio(folio);
  read_unlock_irqrestore(&registry->lock, flags);
}

unsigned long cache_ext_ds_registry_write_lock(struct folio* folio)
{
  unsigned long flags;
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_folio(folio);
  write_lock_irqsave(&registry->lock, flags);
  return flags;
}

void cache_ext_ds_registry_write_unlock(struct folio* folio, unsigned long flags)
{
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_folio(folio);
  write_unlock_irqrestore(&registry->lock, flags);
}

void cache_ext_ds_registry_del_all(struct mem_cgroup* memcg)
{
  unsigned long flags;
  int bkt;
  struct hlist_node* tmp;
  struct cache_ext_list* cur_list;
  struct cache_ext_list_node *node, *node_tmp;
  struct cache_ext_ghost_fifo *ghost;
  struct cache_ext_ds_registry* registry = cache_ext_ds_registry_from_memcg(memcg);
  write_lock_irqsave(&registry->lock, flags);
  registry->closing = true;
  WRITE_ONCE(registry->generation, 0);
  ghost = rcu_dereference_protected(registry->ghost_fifo, 1);
  RCU_INIT_POINTER(registry->ghost_fifo, NULL);
  hash_for_each_safe(registry->ds_hash, bkt, tmp, cur_list, h_node)
  {
    hash_del(&cur_list->h_node);
    cache_ext_list_free(cur_list);
  }
  registry->nr_entries = 0;

  spin_lock(&registry->all_nodes_lock);
  list_for_each_entry_safe(node, node_tmp, &registry->all_nodes, all_node)
  {
    struct folio* folio = READ_ONCE(node->folio);

    /* New page-cache entries created after detach closed the registry have
     * no policy membership. Keep their base node alive across this sweep.
     */
    if (atomic_read(&node->state) & CACHE_EXT_NODE_DETACH_PRESERVE) {
      atomic_andnot(CACHE_EXT_NODE_DETACH_PRESERVE, &node->state);
      continue;
    }

    cache_ext_list_node_mark_removed(node);
    if (folio && READ_ONCE(folio->cache_ext_node) == node)
      WRITE_ONCE(folio->cache_ext_node, NULL);
    if (!list_empty(&node->node))
      list_del_init(&node->node);
    list_del_init(&node->all_node);
    atomic64_dec(&registry->nr_nodes);
    cache_ext_list_node_free_removed(node);
  }
  spin_unlock(&registry->all_nodes_lock);

  write_unlock_irqrestore(&registry->lock, flags);
  cache_ext_ghost_fifo_retire(ghost);
}

// BPF API

__bpf_kfunc u64 bpf_cache_ext_ds_registry_new_list(struct mem_cgroup* memcg)
{
  return (u64)cache_ext_ds_registry_new_list(memcg);
}

/* Read once at policy init; not a per-access memcg lookup. */
__bpf_kfunc u64 bpf_cache_ext_policy_generation(struct mem_cgroup* memcg)
{
  if (!memcg)
    return 0;
  return READ_ONCE(cache_ext_ds_registry_from_memcg(memcg)->generation);
}

__bpf_kfunc u64 bpf_cache_ext_ds_registry_new_list_from_folio(struct folio* folio)
{
  struct mem_cgroup* memcg = folio_memcg(folio);
  if (!memcg)
    return 0;
  return (u64)cache_ext_ds_registry_new_list(memcg);
}

BTF_SET8_START(cache_ext_registry_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_ds_registry_new_list)
BTF_ID_FLAGS(func, bpf_cache_ext_policy_generation)
BTF_ID_FLAGS(func, bpf_cache_ext_ds_registry_new_list_from_folio)
BTF_SET8_END(cache_ext_registry_ops)

static const struct btf_kfunc_id_set cache_ext_kfunc_set_registry_ops = {
    .owner = THIS_MODULE,
    .set = &cache_ext_registry_ops,
};

__bpf_kfunc u64 bpf_cache_ext_folio_to_handle(struct folio* folio, u64 secret_key)
{
  if (!folio)
    return 0;
  return (u64)folio ^ secret_key;
}

__bpf_kfunc u64 bpf_cache_ext_memcg_to_handle(struct mem_cgroup* memcg, u64 secret_key)
{
  if (!memcg)
    return 0;
  return (u64)memcg ^ secret_key;
}

__bpf_kfunc u64 bpf_cache_ext_ctx_to_handle(struct cache_ext_eviction_ctx* ctx, u64 secret_key)
{
  if (!ctx)
    return 0;
  return (u64)ctx ^ secret_key;
}

__bpf_kfunc struct folio* bpf_cache_ext_handle_to_folio(u64 handle, u64 secret_key)
{
  // unsigned long addr = (unsigned long)(handle ^ secret_key);
  // struct folio* f = (struct folio*)addr;
  // if (addr & (PAGE_SIZE - 1))
  //   return NULL;
  // if (!virt_addr_valid(f))
  //   return NULL;
  // return f;
  return (struct folio*)(handle ^ secret_key);
}

__bpf_kfunc struct mem_cgroup* bpf_cache_ext_handle_to_memcg(u64 handle, u64 secret_key)
{
  return (struct mem_cgroup*)(handle ^ secret_key);
}

__bpf_kfunc struct cache_ext_eviction_ctx* bpf_cache_ext_handle_to_ctx(u64 handle, u64 secret_key)
{
  return (struct cache_ext_eviction_ctx*)(handle ^ secret_key);
}

__bpf_kfunc u64 bpf_cache_ext_evicted_ctx_to_handle(struct cache_ext_evicted_ctx* ctx, u64 secret_key)
{
  if (!ctx)
    return 0;
  return (u64)ctx ^ secret_key;
}

__bpf_kfunc struct cache_ext_evicted_ctx* bpf_cache_ext_handle_to_evicted_ctx(u64 handle, u64 secret_key)
{
  return (struct cache_ext_evicted_ctx*)(handle ^ secret_key);
}

__bpf_kfunc struct mem_cgroup* bpf_cgroup_to_memcg(struct cgroup* cgrp)
{
#ifdef CONFIG_MEMCG
  if (!cgrp)
    return NULL;

  struct cgroup_subsys_state* css;

  // cgroup_get_e_css 获取指定子系统的 css
  // &memory_cgrp_subsys: 内存子系统的描述符
  css = cgroup_get_e_css(cgrp, &memory_cgrp_subsys);

  if (!css)
    return NULL;

  return mem_cgroup_from_css(css);
#else
  return NULL;
#endif
}

__bpf_kfunc struct mem_cgroup* bpf_cache_ext_folio_to_memcg(struct folio* folio)
{
  if (!folio)
    return NULL;
  return folio_memcg(folio);
}

/* Load-time capability dependency: reject diagnostic policies on old kernels
 * rather than silently treating every node as never admitted.
 */
__bpf_kfunc u32 bpf_cache_ext_admission_tracking_mask(void)
{
  return CACHE_EXT_NODE_EVER_ADMITTED;
}

__bpf_kfunc struct cache_ext_list_node* bpf_cache_ext_folio_to_node(struct folio* folio)
{
  if (!folio)
    return NULL;

  /*
   * Fast path: valid_folios_add() publishes the per-folio cache_ext node
   * directly on struct page/folio.  This avoids the bucket spinlock and hash
   * lookup on the folio_accessed hot path.  valid_folios_set remains the
   * authoritative registry and fallback below.
   */
  struct cache_ext_list_node* node = READ_ONCE(folio->cache_ext_node);
  if (node && !cache_ext_list_node_removed(node) &&
      !cache_ext_list_node_freed(node) &&
      READ_ONCE(node->folio) == folio)
    return node;

  return NULL;
}

/* Same lifetime contract as folio_to_node: the caller must protect the folio
 * and node (accessed runs inside RCU). Acquire pairs with admit_tail's publish.
 * A generation is neither an RCU read lock nor a reference/pin.
 */
__bpf_kfunc struct cache_ext_list_node*
bpf_cache_ext_folio_to_ready_node(struct folio* folio, u64 generation)
{
  struct cache_ext_list_node* node = cache_ext_folio_to_node_fast(folio);

  if (!node || !generation ||
      smp_load_acquire(&node->ready_generation) != generation)
    return NULL;
  return node;
}

static inline void metadata_copy(u64* dst, const void* src, u32 sz)
{
  const u64* s = src;
  if (sz >= 16) {
    dst[0] = s[0];
    dst[1] = s[1];
  } else if (sz >= 8) {
    dst[0] = s[0];
  }
}

__bpf_kfunc int bpf_cache_ext_folio_set_metadata(struct folio* folio,
                                                  void* data, u32 data__sz)
{
  struct cache_ext_list_node* node = bpf_cache_ext_folio_to_node(folio);
  if (!node || data__sz > sizeof(node->metadata))
    return -EINVAL;
  metadata_copy(node->metadata, data, data__sz);
  return 0;
}

__bpf_kfunc u64 bpf_cache_ext_folio_add_metadata(struct folio* folio, u32 idx,
                                                  u64 val)
{
  struct cache_ext_list_node* node = bpf_cache_ext_folio_to_node(folio);
  if (!node || idx > 1)
    return 0;
  return __sync_fetch_and_add(&node->metadata[idx], val);
}

__bpf_kfunc int bpf_cache_ext_node_set_metadata(
    struct cache_ext_list_node* node, void* data, u32 data__sz)
{
  if (!node || data__sz > sizeof(node->metadata))
    return -EINVAL;
  metadata_copy(node->metadata, data, data__sz);
  return 0;
}

__bpf_kfunc u64 bpf_cache_ext_node_add_metadata(
    struct cache_ext_list_node* node, u32 idx, u64 val)
{
  if (!node || idx > 1)
    return 0;
  return __sync_fetch_and_add(&node->metadata[idx], val);
}

BTF_SET8_START(cache_ext_handle_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_admission_tracking_mask)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_to_handle)
BTF_ID_FLAGS(func, bpf_cache_ext_memcg_to_handle)
BTF_ID_FLAGS(func, bpf_cache_ext_ctx_to_handle)
BTF_ID_FLAGS(func, bpf_cache_ext_handle_to_folio, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_handle_to_memcg, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_handle_to_ctx, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_evicted_ctx_to_handle)
BTF_ID_FLAGS(func, bpf_cache_ext_handle_to_evicted_ctx, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cgroup_to_memcg, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_to_memcg, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_to_node, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_to_ready_node, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_set_metadata)
BTF_ID_FLAGS(func, bpf_cache_ext_folio_add_metadata)
BTF_ID_FLAGS(func, bpf_cache_ext_node_set_metadata)
BTF_ID_FLAGS(func, bpf_cache_ext_node_add_metadata)
BTF_SET8_END(cache_ext_handle_ops)

static const struct btf_kfunc_id_set cache_ext_kfunc_set_handle_ops = {
    .owner = THIS_MODULE,
    .set = &cache_ext_handle_ops,
};

__bpf_kfunc int bpf_cache_ext_map_update(struct bpf_map* map,
                                         void* key, u32 key__sz,
                                         void* value, u32 value__sz)
{
  if (!map || !key || !value)
    return -EINVAL;
  if (key__sz != map->key_size || value__sz != map->value_size)
    return -EINVAL;

  rcu_read_lock();
  int err = map->ops->map_update_elem(map, key, value, BPF_ANY);
  rcu_read_unlock();

  return err;
}

__bpf_kfunc int bpf_cache_ext_map_delete(struct bpf_map* map,
                                         void* key, u32 key__sz)
{
  if (!map || !key)
    return -EINVAL;
  if (key__sz != map->key_size)
    return -EINVAL;

  rcu_read_lock();
  int err = map->ops->map_delete_elem(map, key);
  rcu_read_unlock();

  return err;
}

// 通用大结构体
struct cache_ext_val_buffer
{
  u8 raw_data[64];
};

__bpf_kfunc struct cache_ext_val_buffer*
bpf_cache_ext_map_lookup(struct bpf_map* map, void* key, u32 key__sz)
{
  if (!key || (key__sz != map->key_size))
    return NULL;

  return (struct cache_ext_val_buffer*)map->ops->map_lookup_elem(map, key);
}

// __bpf_kfunc int bpf_cache_ext_map_set_value(struct bpf_map* map,
//                                             void* key, u32 key__sz,
//                                             u32 offset,
//                                             void* value, u32 value__sz)
// {
//   if (key__sz != map->key_size)
//     return -EINVAL;
//   void* ptr = map->ops->map_lookup_elem(map, key);
//   if (!ptr)
//     return -ENOENT;
//   if (unlikely(offset + value__sz > map->value_size))
//     return -EINVAL;
//   memcpy(ptr + offset, value, value__sz);
//   return 0;
// }

#define DEFINE_CACHE_EXT_MAP_SET(type, suffix)                                        \
  __bpf_kfunc int bpf_cache_ext_map_set_##suffix(struct bpf_map* map, void* key,      \
                                                 u32 key__sz, u32 offset, type value) \
  {                                                                                   \
    if (key__sz != map->key_size)                                                     \
      return -EINVAL;                                                                 \
                                                                                      \
    void* ptr = map->ops->map_lookup_elem(map, key);                                  \
    if (!ptr)                                                                         \
      return -ENOENT;                                                                 \
                                                                                      \
    if (unlikely(offset + sizeof(type) > map->value_size))                            \
      return -EINVAL;                                                                 \
                                                                                      \
    *(type*)(ptr + offset) = value;                                                   \
    return 0;                                                                         \
  }

// 2. 一键展开，生成你需要的各种类型函数
DEFINE_CACHE_EXT_MAP_SET(u64, u64)
DEFINE_CACHE_EXT_MAP_SET(u32, u32)
DEFINE_CACHE_EXT_MAP_SET(bool, bool)

__bpf_kfunc s64 bpf_cache_ext_map_inc(struct bpf_map* map,
                                      void* key, u32 key__sz,
                                      u32 offset, s64 max_limit)
{
  if (key__sz != map->key_size)
    return -EINVAL;

  void* ptr = map->ops->map_lookup_elem(map, key);
  if (!ptr)
    return -ENOENT;
  if (unlikely(offset + sizeof(s64) > map->value_size))
    return -EINVAL;

  s64* target = (s64*)(ptr + offset);
  s64 old, new;
  do
  {
    old = READ_ONCE(*target);
    if (old >= max_limit)
      return old;
    new = old + 1;
  } while (cmpxchg(target, old, new) != old);
  return new;
}

__bpf_kfunc s64 bpf_cache_ext_map_dec(struct bpf_map* map,
                                      void* key, u32 key__sz,
                                      u32 offset, s64 min_limit)
{
  if (key__sz != map->key_size)
    return -EINVAL;

  void* ptr = map->ops->map_lookup_elem(map, key);
  if (!ptr)
    return -ENOENT;
  if (unlikely(offset + sizeof(s64) > map->value_size))
    return -EINVAL;

  s64* target = (s64*)(ptr + offset);
  s64 old, new;
  do
  {
    old = READ_ONCE(*target);
    if (old <= min_limit)
      return old;
    new = old - 1;
  } while (cmpxchg(target, old, new) != old);
  return new;
}

BTF_SET8_START(cache_ext_map_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_map_update)
BTF_ID_FLAGS(func, bpf_cache_ext_map_delete)
BTF_ID_FLAGS(func, bpf_cache_ext_map_lookup, KF_RET_NULL)
BTF_ID_FLAGS(func, bpf_cache_ext_map_set_u64) // 必须明确写出全名
BTF_ID_FLAGS(func, bpf_cache_ext_map_set_u32)
BTF_ID_FLAGS(func, bpf_cache_ext_map_set_bool)
BTF_ID_FLAGS(func, bpf_cache_ext_map_inc)
BTF_ID_FLAGS(func, bpf_cache_ext_map_dec)
BTF_SET8_END(cache_ext_map_ops)

static const struct btf_kfunc_id_set cache_ext_kfunc_set_map_ops = {
    .owner = THIS_MODULE,
    .set = &cache_ext_map_ops,
};

static int __init register_cache_ext_kfuncs(void)
{
  int ret;

  if ((ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_STRUCT_OPS, &cache_ext_kfunc_set_list_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_STRUCT_OPS, &cache_ext_kfunc_set_registry_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_STRUCT_OPS, &cache_ext_kfunc_set_handle_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_STRUCT_OPS, &cache_ext_kfunc_set_map_ops)))
  {
    pr_err("cache_ext: failed to register kfunc sets (%d)\n", ret);
    return ret;
  }
  if ((ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_TRACING, &cache_ext_kfunc_set_list_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_TRACING, &cache_ext_kfunc_set_registry_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_TRACING, &cache_ext_kfunc_set_handle_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_TRACING, &cache_ext_kfunc_set_map_ops)))
  {
    pr_err("cache_ext: failed to register TRACING kfuncs\n");
    return ret;
  }
  if ((ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_SYSCALL, &cache_ext_kfunc_set_list_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_SYSCALL, &cache_ext_kfunc_set_registry_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_SYSCALL, &cache_ext_kfunc_set_handle_ops)) ||
      (ret = register_btf_kfunc_id_set(
           BPF_PROG_TYPE_SYSCALL, &cache_ext_kfunc_set_map_ops)))
  {
    pr_err("cache_ext: failed to register SYSCALL kfuncs\n");
    return ret;
  }
  pr_info("version string lalakis1\n");

  pr_info("BTF IDs:\n");
  for (int i = 0; i < cache_ext_list_ops.cnt; i++)
  {
    pr_info("%d: %d\n", i, cache_ext_list_ops.pairs[i].id);
  }

  return 0;
}

__initcall(register_cache_ext_kfuncs);
