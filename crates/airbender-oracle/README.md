# airbender-oracle

The oracle of Airbender guests. For now it holds the query-ID map (`query_ids`): the subspaces
of the IDs, and the IDs of the subspaces the platform owns (system and advice). ZKsync OS
re-exports them and assigns the IDs of its own subspaces.

The transport of the queries is still the querier's own.
