// Conexión servidor a servidor con el ERP: la clave nunca llega al navegador.
const fail = (message, statusCode) => Object.assign(new Error(message), { statusCode });

function createErp({ url, key, fetcher = fetch }) {
    const base = () => String(url() || '').replace(/\/$/, '');
    const isConfigured = () => Boolean(base() && key());

    async function send(path, body) {
        if (!isConfigured()) throw fail('La facturación todavía no está disponible.', 409);
        try {
            return await fetcher(`${base()}/integrations/billing${path}`, {
                ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
                headers: { 'x-integration-key': key(), 'Content-Type': 'application/json' },
                signal: AbortSignal.timeout(30000),
            });
        } catch {
            throw fail('No pudimos consultar tu cuenta. Inténtalo en unos minutos.', 502);
        }
    }

    async function call(path, body) {
        const response = await send(path, body);
        const payload = await response.json().catch(() => null);
        if (response.ok && payload?.ok) return payload.data;
        console.error('ERP:', response.status, payload?.message);
        // Los avisos de negocio (cuota ya pagada, cotización vencida) sí se muestran.
        if ([400, 404, 409].includes(response.status) && payload?.message) throw fail(payload.message, 409);
        throw fail('No pudimos consultar tu cuenta. Inténtalo en unos minutos.', 502);
    }

    const customer = (id) => `/customers/${encodeURIComponent(id)}`;

    return {
        isConfigured,
        customers: (search) => call(`/customers?search=${encodeURIComponent(search)}`),
        statement: (customerId) => call(customer(customerId)),
        overdue: (days) => call(`/overdue?days=${days}`),
        quote: (customerId, contractId, body) => call(`${customer(customerId)}/contracts/${encodeURIComponent(contractId)}/quote`, body),
        register: (customerId, body) => call(`${customer(customerId)}/payments`, body),
        sale: (body) => call('/sales', body),
        saleDocument: (invoiceId) => pdf(`/sales/${encodeURIComponent(invoiceId)}/pdf`),
        document: (customerId, chargeId) => pdf(`${customer(customerId)}/charges/${encodeURIComponent(chargeId)}/pdf`),
    };

    async function pdf(path) {
            const response = await send(path);
            if (!response.ok) throw fail('Ese comprobante todavía no está disponible.', 404);
            return Buffer.from(await response.arrayBuffer());
    }
}

module.exports = { createErp };
