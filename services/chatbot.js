// El chatbot solo entrega respuestas. api-auth le firma un permiso corto por cada compra
// pagada y el chatbot vuelve a preguntar aquí si el permiso es auténtico.
const jwt = require('jsonwebtoken');

const fail = (message, statusCode) => Object.assign(new Error(message), { statusCode });
const PURPOSE = 'credits';

function createGrants({ secret }) {
    return {
        sign: (data) => jwt.sign({ ...data, purpose: PURPOSE }, secret(), { expiresIn: '1m' }),
        read(token) {
            try {
                const { purpose, domain, credits, amount, currency, reference } = jwt.verify(String(token || ''), secret());
                if (purpose === PURPOSE) return { domain, credits, amount, currency, reference };
            } catch {
                // Vencido o con otra firma.
            }
            throw fail('Permiso no válido.', 401);
        },
    };
}

function createChatbot({ url, grants, fetcher = fetch }) {
    /** Con `credits: 0` solo pregunta si la tienda puede usar el chatbot. */
    async function send(data) {
        const response = await fetcher(`${url().replace(/\/$/, '')}/internal/credits`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${grants.sign(data)}` },
            signal: AbortSignal.timeout(20000),
        });
        const payload = await response.json().catch(() => null);
        if (!response.ok || !payload?.status) throw new Error(payload?.message || `Chatbot ${response.status}`);
        return payload.data;
    }
    return { send };
}

// Una tienda solo compra para sus propios dominios.
function createDomains({ url, fetcher = fetch }) {
    return async (authorization, domain) => {
        let list;
        try {
            const response = await fetcher(url(), { headers: { Authorization: authorization }, signal: AbortSignal.timeout(10000) });
            list = response.ok ? await response.json() : null;
        } catch {
            list = null;
        }
        if (!Array.isArray(list)) throw fail('No fue posible validar tu tienda. Inténtalo en unos minutos.', 502);
        if (!list.some((item) => item.domain === domain)) throw fail('No tienes acceso a esta tienda.', 403);
    };
}

module.exports = { createGrants, createChatbot, createDomains };
