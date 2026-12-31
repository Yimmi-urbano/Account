// Estado de cada tienda (domains.status). El ERP dice en una sola consulta qué contratos están
// morosos; aquí se cruza con las tiendas y solo se escriben las que cambian.
// Solo se suspende con certeza: si el ERP falla no se toca nada.
const DAYS = 5;
const FRESH_MS = 5 * 60_000;

function createSuspension({ store, erp, now = () => new Date() }) {
    let queue = Promise.resolve();
    let last = 0;

    async function run() {
        await store.assignBusinesses();
        if (!erp.isConfigured()) return { checked: false, changed: [] };
        const overdue = new Set((await erp.overdue(DAYS)).contractIds);
        const [stores, exempt, charged] = await Promise.all([
            store.listBilledStores(),
            store.exemptBusinesses(),
            // Ya pagó y solo falta registrarlo en el ERP.
            store.accountsWithChargedInstallments(),
        ]);
        const changed = stores.map((item) => {
            const suspend = Boolean(item.contractId) && overdue.has(item.contractId)
                && !exempt.includes(String(item.businessId)) && !charged.includes(item.userID);
            return { domain: item.domain, status: suspend ? 'suspended' : 'active', previous: item.status || 'active' };
        }).filter((item) => item.status !== item.previous);
        if (changed.length) await store.saveStatuses(changed, now());
        last = now().getTime();
        return { checked: true, changed: changed.map(({ domain, status }) => ({ domain, status })) };
    }

    /** Una pasada tras otra: un cambio hecho mientras corre otra no se pierde. */
    const sync = () => {
        const next = queue.then(run);
        queue = next.catch(() => {});
        return next;
    };

    return {
        sync,
        /** Para la tarea programada: no repite el trabajo si ya se hizo hace poco. */
        syncIfStale: async () => (now().getTime() - last < FRESH_MS ? { checked: false, changed: [] } : sync()),
        /** Tras un pago o un cambio de la plataforma; un fallo no rompe esa operación. */
        refresh: () => sync().catch((error) => console.error('Suspensión:', error.message)),
    };
}

module.exports = { createSuspension, DAYS };
