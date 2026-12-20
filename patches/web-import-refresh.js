// Replacement for the shared post-import hook in the pinned DAED web build.
// Y is its query key factory and X invalidates batches of unrelated lists.
async function Ho(client) {
    const config = Y.config;
    const summary = config.summary();
    const items = config.item();

    // A GET from before the import must not repopulate the old selection.
    await client.cancelQueries({ queryKey: config.root() });

    async function refreshConfig() {
        await client.invalidateQueries({ queryKey: summary, exact: true });
        const state = client.getQueryState(summary);
        // A failed refresh can retain the previous data. Never use those IDs.
        if (state?.status !== 'success' || state.isInvalidated || !Array.isArray(state.data?.configs)) {
            return client.invalidateQueries({ queryKey: items, refetchType: 'none' });
        }

        const ids = new Set(state.data.configs.map(row => String(row.id)));
        const present = query => ids.has(String(query.queryKey[items.length]));
        client.removeQueries({ queryKey: items, predicate: query => !present(query) });
        // Restoring can change the data without changing its ID. Reuse any
        // fresh request already started by the new selection's observer.
        return client.invalidateQueries(
            { queryKey: items, predicate: present },
            { cancelRefetch: false }
        );
    }

    await Promise.all([
        refreshConfig(),
        X(client, [
            config.expanded(), Y.dns.summary(), Y.dns.expanded(),
            Y.routing.summary(), Y.routing.expanded(), Y.group.summary(), Y.group.expanded(),
            Y.node.list(), Y.subscription.summary(), Y.subscription.expanded(),
            Y.general.state(), Y.storage(), Y.user()
        ])
    ]);
}
