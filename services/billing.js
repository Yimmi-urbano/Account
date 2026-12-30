// Todo lo que se cobra pasa por aquí: se cobra con Culqi, se registra en el ERP
// y, si es un paquete, se entrega al servicio que lo usa.
const crypto = require('crypto');

const fail = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });
const ID = /^[a-f0-9]{24}$/i;
const PAYABLE = ['planned', 'charge_created', 'overdue'];
const TOKEN = /^(tkn|ype)_(test|live)_[A-Za-z0-9]+$/;
const EMAIL = /^[^@\s]+@[^@\s]+$/;

const contractView = ({ contract, schedule }) => ({
    id: contract._id,
    number: contract.number,
    status: contract.status,
    startDate: contract.startDate,
    endDate: contract.endDate || null,
    currency: contract.currency,
    total: contract.total,
    schedule: (schedule || []).map((item) => ({
        id: item._id,
        number: item.installmentNumber,
        periodStart: item.periodStart,
        periodEnd: item.periodEnd,
        dueDate: item.dueDate,
        total: item.total,
        status: item.status,
        label: item.timingLabel || null,
        late: item.timingStatus === 'overdue',
        // Ya toca pagarla: hoy, en plazo de gracia o vencida.
        due: ['due_today', 'in_grace', 'overdue'].includes(item.timingStatus),
        chargeId: item.chargeId || null,
        payable: ['active', 'expired'].includes(contract.status) && PAYABLE.includes(item.status) && !(item.paidAmount > 0),
    })),
});

const purchaseView = (item) => ({
    id: item.quoteId,
    domain: item.domain,
    credits: item.credits,
    amount: item.amount,
    currency: item.currency,
    date: item.createdAt,
    delivered: Boolean(item.deliveredAt),
    document: item.invoiceNumber || null,
});

const paymentView = (item) => ({
    id: item._id,
    amount: item.amount,
    currency: item.currency,
    date: item.paymentDate,
    method: item.paymentMethod,
    status: item.status,
    document: item.invoiceId?.correlativo || null,
});

function createBilling({ store, erp, culqi, culqiKeys, chatbot, packages }) {
    const paying = new Set();
    const settling = new Map();

    const linkOf = async (account) => {
        const link = await store.getBillingLink(account);
        if (!link) throw fail('Tu cuenta todavía no tiene un contrato asignado.', 409);
        return link;
    };

    const update = async (payment, value) => {
        Object.assign(payment, value);
        await store.saveBillingPayment(payment.account, payment.quoteId, value);
    };

    async function registerSale(payment) {
        const [link, profile] = await Promise.all([store.getBillingLink(payment.account), store.getProfile(payment.account)]);
        const sale = await erp.sale({
            chargeId: payment.chargeId,
            amount: payment.amount,
            description: `${payment.credits} respuestas del chatbot para ${payment.domain}`,
            ...(link ? { customerId: link.customerId } : profile ? { customer: profile } : {}),
        });
        return { invoiceId: String(sale.invoiceId), invoiceNumber: sale.number };
    }

    async function register(payment) {
        try {
            const invoice = payment.kind === 'answers'
                ? await registerSale(payment)
                : await erp.register(payment.customerId, { quoteId: payment.quoteId, chargeId: payment.chargeId, amount: payment.amount }) && {};
            await update(payment, { ...invoice, status: 'registered', error: null });
            return true;
        } catch (error) {
            console.error('Pago cobrado sin registrar:', payment.account, payment.chargeId, error.message);
            await update(payment, { error: error.message });
            return false;
        }
    }

    // El chatbot suma una sola vez por cargo: reintentar es seguro.
    async function deliver(payment) {
        if (payment.deliveredAt) return true;
        try {
            await chatbot.send({ domain: payment.domain, credits: payment.credits, amount: payment.amount, currency: 'S/', reference: payment.chargeId });
            await update(payment, { deliveredAt: new Date() });
            return true;
        } catch (error) {
            console.error('Pago cobrado sin entregar:', payment.account, payment.chargeId, error.message);
            return false;
        }
    }

    /** Lo que falte de un cobro: primero el servicio al cliente, después el ERP. */
    async function fulfill(payment) {
        const delivered = payment.kind === 'answers' ? await deliver(payment) : true;
        const registered = payment.status === 'registered' || await register(payment);
        return { delivered, registered };
    }

    // Antes de cobrar de nuevo se cierran los pagos que quedaron a medias.
    function settle(account) {
        // Dos pantallas a la vez no deben reintentar el mismo pago en paralelo.
        if (!settling.has(account)) settling.set(account, closeOpen(account).finally(() => settling.delete(account)));
        return settling.get(account);
    }

    async function closeOpen(account) {
        const open = await store.pendingBillingPayments(account);
        let unsettled = 0;
        for (const payment of open) {
            if (payment.status === 'charging') {
                const keys = await culqiKeys();
                const found = keys && await culqi.findPaid({ secretKey: keys.secretKey, email: payment.email, amount: Math.round(payment.amount * 100), orderId: payment.quoteId, account });
                if (!found) continue;
                await update(payment, { status: 'charged', chargeId: found.id });
            }
            // Solo las cuotas pendientes impiden volver a pagar.
            const { registered } = await fulfill(payment);
            if (!registered && payment.kind !== 'answers') unsettled += 1;
        }
        return unsettled;
    }

    async function summary(account) {
        const link = await store.getBillingLink(account);
        const pending = await settle(account);
        const purchases = (await store.listPurchases(account)).map(purchaseView);
        if (!erp.isConfigured() || !link) return { linked: false, contracts: [], payments: [], purchases, pending: 0, checkout: null };
        const [statement, keys] = await Promise.all([erp.statement(link.customerId), culqiKeys()]);
        return {
            linked: true,
            customer: { name: statement.customer.razonSocial, numDoc: statement.customer.numDoc },
            contracts: statement.contracts.map(contractView),
            payments: statement.payments.map(paymentView),
            purchases,
            pending,
            checkout: keys ? { publicKey: keys.publicKey } : null,
        };
    }

    async function quote(account, { contractId, scheduleItemIds }) {
        const link = await linkOf(account);
        if (!ID.test(contractId) || !Array.isArray(scheduleItemIds) || !scheduleItemIds.length || scheduleItemIds.length > 100 || !scheduleItemIds.every((id) => ID.test(id))) throw fail('Elige las cuotas a pagar.');
        if (await settle(account)) throw fail('Tienes un pago cobrado que todavía se está registrando. No vuelvas a pagar.', 409);
        const data = await erp.quote(link.customerId, contractId, { scheduleItemIds, idempotencyKey: `creceidea-${crypto.randomUUID()}` });
        await store.saveBillingPayment(account, data._id, { account, quoteId: data._id, customerId: link.customerId, amount: data.total, currency: data.currency, status: 'quoted' });
        return { quoteId: data._id, amount: data.total, discount: data.discountAmount || 0, currency: data.currency };
    }

    async function chargeOnce(keys, payment, { token, email, deviceId, authentication3DS }, description) {
        if (payment.status === 'charged') return 'paid';
        const request = { secretKey: keys.secretKey, email, amount: Math.round(payment.amount * 100), orderId: payment.quoteId, account: payment.account };
        const previous = await culqi.findPaid(request);
        await update(payment, { status: 'charging', email });
        const charge = previous ? { status: 'paid', id: previous.id } : await culqi.charge({
            ...request, token, currency: payment.currency, deviceId: deviceId || null, description,
            authentication3DS: authentication3DS && typeof authentication3DS === 'object' ? authentication3DS : null,
        });
        if (charge.status === 'paid') await update(payment, { status: 'charged', chargeId: charge.id });
        return charge.status;
    }

    /** Compra de respuestas. El importe sale del paquete guardado, nunca del navegador. */
    async function buy(account, domain, body) {
        const keys = await culqiKeys();
        if (!keys) throw fail('El pago en línea todavía no está disponible.', 409);
        const { token, email, deviceId, authentication3DS } = body;
        const id = String(body.purchaseId || '');
        const pack = (await packages()).find((item) => item.credits === Number(body.credits));
        if (!pack || pack.price !== Number(body.price)) throw fail('El plan cambió. Vuelve a cargar la página.', 409);
        if (!TOKEN.test(token) || !EMAIL.test(email) || !/^[A-Za-z0-9-]{16,64}$/.test(id)) throw fail('Datos de pago no válidos.');
        if (paying.has(account)) throw fail('Ya hay un pago en proceso. Espera un momento.', 409);
        paying.add(account);
        try {
            let payment = await store.getBillingPayment(account, id);
            if (payment && (payment.domain !== domain || payment.credits !== pack.credits)) throw fail('Vuelve a cargar la página para comprar.', 409);
            if (!payment) {
                const chatbotStore = await chatbot.send({ domain, credits: 0 }).catch(() => null);
                if (!chatbotStore) throw fail('El chatbot no responde ahora. Inténtalo en unos minutos.', 502);
                if (!chatbotStore.allowed) throw fail('El chatbot no está habilitado para tu tienda.', 403);
                payment = { account, quoteId: id, kind: 'answers', domain, credits: pack.credits, amount: pack.price, currency: 'PEN', status: 'quoted' };
                await store.saveBillingPayment(account, id, payment);
            }
            if (!payment.chargeId) {
                const status = await chargeOnce(keys, payment, { token, email, deviceId, authentication3DS }, `Chatbot ${pack.credits} respuestas ${domain}`);
                if (status !== 'paid') return { result: status };
            }
            const { delivered } = await fulfill(payment);
            return { result: delivered ? 'paid' : 'delivering' };
        } finally {
            paying.delete(account);
        }
    }

    async function offer(account) {
        await settle(account);
        const [list, keys] = await Promise.all([packages(), culqiKeys()]);
        return { packages: list, checkout: keys ? { publicKey: keys.publicKey } : null };
    }

    const purchaseDocument = async (account, id) => {
        const payment = await store.getBillingPayment(account, String(id));
        if (!payment?.invoiceId) throw fail('Ese comprobante todavía no está disponible.', 404);
        return erp.saleDocument(payment.invoiceId);
    };

    async function pay(account, body) {
        const keys = await culqiKeys();
        if (!keys) throw fail('El pago en línea todavía no está disponible.', 409);
        const { token, email, quoteId, deviceId, authentication3DS } = body;
        if (!TOKEN.test(token) || !EMAIL.test(email) || !ID.test(quoteId)) throw fail('Datos de pago no válidos.');
        if (paying.has(account)) throw fail('Ya hay un pago en proceso. Espera un momento.', 409);
        paying.add(account);
        try {
            const payment = await store.getBillingPayment(account, quoteId);
            if (!payment) throw fail('El monto cambió. Vuelve a elegir las cuotas.', 409);
            if (payment.status === 'registered') return { result: 'paid' };
            const status = await chargeOnce(keys, payment, { token, email, deviceId, authentication3DS }, 'Plan Creceidea');
            if (status !== 'paid') return { result: status };
            // El dinero ya entró: si el ERP falla se avisa que no vuelva a pagar.
            return { result: await register(payment) ? 'paid' : 'registering' };
        } finally {
            paying.delete(account);
        }
    }

    const document = async (account, chargeId) => {
        if (!ID.test(chargeId)) throw fail('Comprobante no válido.');
        return erp.document((await linkOf(account)).customerId, chargeId);
    };

    async function link(email, { customerId, name, numDoc }) {
        if (!await store.findAccount(email)) throw fail('No hay una cuenta con ese correo.', 404);
        if (customerId && !ID.test(customerId)) throw fail('Cliente no válido.');
        await store.saveCustomer(email, customerId ? { customerId, name: String(name || '').slice(0, 200), numDoc: String(numDoc || '').slice(0, 20) } : null);
        return store.findAccount(email);
    }

    return { summary, quote, pay, buy, offer, purchaseDocument, document, link, account: (email) => store.findAccount(email), customers: (search) => erp.customers(search) };
}

module.exports = { createBilling };
