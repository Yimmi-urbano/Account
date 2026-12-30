// Decide si el catálogo de una tienda se muestra "en mantenimiento" por falta de pago.
// Solo se suspende con certeza: ante cualquier duda o error la tienda sigue visible.
const DAYS = 5;
const FRESH_MS = 5 * 60_000;
const DAY_MS = 86_400_000;

// Días calendario en Lima.
const day = (value) => Math.floor((new Date(value).getTime() - 5 * 3_600_000) / DAY_MS);

/** Una cuota sin pagar con más de `days` días vencida, en un contrato aceptado. */
function isOverdue(statement, now, days = DAYS) {
    return (statement?.contracts || [])
        .filter(({ contract }) => ['active', 'expired'].includes(contract.status))
        .some(({ schedule }) => (schedule || []).some((item) =>
            !['paid', 'cancelled'].includes(item.status)
            && Number(item.balance ?? item.total) > 0
            && day(now) - day(item.dueDate) > days));
}

function createSuspension({ store, erp, now = () => new Date() }) {
    const cache = new Map();

    async function check(domain) {
        const account = await store.getDomainOwner(domain);
        if (!account) return false;
        // Sin contrato asignado (clientes antiguos) o exonerada por decisión comercial.
        const { customer, exemption } = await store.getSuspensionData(account);
        if (!customer || exemption) return false;
        // Ya pagó y solo falta registrarlo en el ERP.
        const open = await store.pendingBillingPayments(account);
        if (open.some((payment) => payment.kind !== 'answers' && payment.status === 'charged')) return false;
        return isOverdue(await erp.statement(customer.customerId), now());
    }

    return {
        async suspended(domain) {
            const found = cache.get(domain);
            if (found && now().getTime() - found.at < FRESH_MS) return found.value;
            let value = false;
            try {
                value = erp.isConfigured() && await check(domain);
            } catch (error) {
                console.error('Suspensión:', domain, error.message);
            }
            if (cache.size > 5000) cache.clear();
            cache.set(domain, { value, at: now().getTime() });
            return value;
        },
        /** Tras un pago o un cambio de la plataforma se vuelve a consultar. */
        forget: () => cache.clear(),
    };
}

module.exports = { createSuspension, isOverdue, DAYS };
