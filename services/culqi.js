// Cobro con Culqi: el navegador genera el token con Culqi Checkout y el cargo se crea aquí
// con la llave secreta. Los datos de la tarjeta nunca pasan por este servidor.
const API = 'https://api.culqi.com/v2';
const SUCCESS = ['venta_exitosa', 'successful_request', 'succesfull_request'];

const fail = (message, statusCode) => Object.assign(new Error(message), { statusCode });

// Las llaves dicen su ambiente; mezclarlas cobraría de verdad en una prueba o al revés.
function environmentOf(publicKey, secretKey) {
    const environment = String(publicKey).match(/^pk_(test|live)_[A-Za-z0-9]{8,}$/)?.[1];
    return environment && new RegExp(`^sk_${environment}_[A-Za-z0-9]{8,}$`).test(secretKey) ? environment : null;
}

function createCulqi({ fetcher = fetch } = {}) {
    async function call(path, secretKey, body) {
        let response;
        try {
            response = await fetcher(`${API}${path}`, {
                ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
                headers: { Authorization: `Bearer ${secretKey}`, 'Content-Type': 'application/json' },
                signal: AbortSignal.timeout(30000),
            });
        } catch {
            throw fail('No pudimos comunicarnos con Culqi. Inténtalo en unos minutos.', 502);
        }
        if (response.status >= 500) throw fail('Culqi no está disponible. Inténtalo en unos minutos.', 502);
        return { ok: response.ok, data: await response.json().catch(() => null) };
    }

    return {
        check: async (secretKey) => (await call('/charges?limit=1', secretKey)).ok,

        /** Cargo ya cobrado de esta compra: una respuesta perdida no debe cobrar dos veces. */
        async findPaid({ secretKey, email, amount, orderId, account }) {
            const query = new URLSearchParams({ email, amount: String(amount), limit: '20' });
            const { ok, data } = await call(`/charges?${query}`, secretKey);
            return (ok && Array.isArray(data?.data) ? data.data : [])
                .find((item) => item?.metadata?.order_id === orderId && item.metadata.account === account && SUCCESS.includes(item.outcome?.type));
        },

        async charge({ secretKey, email, amount, currency, token, description, orderId, account, deviceId, authentication3DS }) {
            const { ok, data } = await call('/charges', secretKey, {
                amount,
                currency_code: currency,
                email,
                source_id: token,
                capture: true,
                description: description.slice(0, 80),
                antifraud_details: deviceId ? { device_finger_print_id: deviceId } : {},
                metadata: { order_id: orderId, account },
                ...(authentication3DS ? { authentication_3DS: authentication3DS } : {}),
            });
            if (data?.action_code === 'REVIEW') return { status: 'authentication' };
            if (ok && data?.object === 'charge' && typeof data.id === 'string') return { status: 'paid', id: data.id };
            // El motivo de Culqi queda en el registro; al cliente le llega su mensaje para el pagador.
            console.error('Culqi:', data?.type, data?.decline_code || data?.code, data?.merchant_message);
            throw fail(data?.user_message || 'El pago fue rechazado. Prueba con otro medio.', 402);
        },
    };
}

module.exports = { createCulqi, environmentOf };
