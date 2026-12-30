// Plan de cada cuenta: se consulta en el ERP, se cobra con Culqi y se registra en el ERP.
const crypto = require('crypto');

const fail = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });
const ID = /^[a-f0-9]{24}$/i;
const PAYABLE = ['planned', 'charge_created', 'overdue'];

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

const paymentView = (item) => ({
    id: item._id,
    amount: item.amount,
    currency: item.currency,
    date: item.paymentDate,
    method: item.paymentMethod,
    status: item.status,
    document: item.invoiceId?.correlativo || null,
});

function createBilling({ store, erp, culqi, culqiKeys }) {
    const paying = new Set();

    const linkOf = async (account) => {
        const link = await store.getBillingLink(account);
        if (!link) throw fail('Tu cuenta todavía no tiene un contrato asignado.', 409);
        return link;
    };

    async function register(payment) {
        try {
            await erp.register(payment.customerId, { quoteId: payment.quoteId, chargeId: payment.chargeId, amount: payment.amount });
            await store.saveBillingPayment(payment.quoteId, { status: 'registered', error: null });
            return true;
        } catch (error) {
            console.error('Pago cobrado sin registrar:', payment.account, payment.chargeId, error.message);
            await store.saveBillingPayment(payment.quoteId, { error: error.message });
            return false;
        }
    }

    // Antes de cobrar de nuevo se cierran los pagos que quedaron a medias.
    async function settle(account) {
        const open = await store.pendingBillingPayments(account);
        let unsettled = 0;
        for (const payment of open) {
            if (payment.status === 'charging') {
                const keys = await culqiKeys();
                const found = keys && await culqi.findPaid({ secretKey: keys.secretKey, email: payment.email, amount: Math.round(payment.amount * 100), orderId: payment.quoteId, account });
                if (!found) continue;
                Object.assign(payment, { status: 'charged', chargeId: found.id });
                await store.saveBillingPayment(payment.quoteId, { status: 'charged', chargeId: found.id });
            }
            if (!await register(payment)) unsettled += 1;
        }
        return unsettled;
    }

    async function summary(account) {
        const link = await store.getBillingLink(account);
        if (!erp.isConfigured() || !link) return { linked: false, contracts: [], payments: [], pending: 0, checkout: null };
        const pending = await settle(account);
        const [statement, keys] = await Promise.all([erp.statement(link.customerId), culqiKeys()]);
        return {
            linked: true,
            customer: { name: statement.customer.razonSocial, numDoc: statement.customer.numDoc },
            contracts: statement.contracts.map(contractView),
            payments: statement.payments.map(paymentView),
            pending,
            checkout: keys ? { publicKey: keys.publicKey } : null,
        };
    }

    async function quote(account, { contractId, scheduleItemIds }) {
        const link = await linkOf(account);
        if (!ID.test(contractId) || !Array.isArray(scheduleItemIds) || !scheduleItemIds.length || scheduleItemIds.length > 100 || !scheduleItemIds.every((id) => ID.test(id))) throw fail('Elige las cuotas a pagar.');
        if (await settle(account)) throw fail('Tienes un pago cobrado que todavía se está registrando. No vuelvas a pagar.', 409);
        const data = await erp.quote(link.customerId, contractId, { scheduleItemIds, idempotencyKey: `creceidea-${crypto.randomUUID()}` });
        await store.saveBillingPayment(data._id, { account, quoteId: data._id, customerId: link.customerId, amount: data.total, currency: data.currency, status: 'quoted' });
        return { quoteId: data._id, amount: data.total, discount: data.discountAmount || 0, currency: data.currency };
    }

    async function pay(account, body) {
        const keys = await culqiKeys();
        if (!keys) throw fail('El pago en línea todavía no está disponible.', 409);
        const { token, email, quoteId, deviceId, authentication3DS } = body;
        if (!/^(tkn|ype)_(test|live)_[A-Za-z0-9]+$/.test(token) || !/^[^@\s]+@[^@\s]+$/.test(email) || !ID.test(quoteId)) throw fail('Datos de pago no válidos.');
        if (paying.has(account)) throw fail('Ya hay un pago en proceso. Espera un momento.', 409);
        paying.add(account);
        try {
            const payment = await store.getBillingPayment(account, quoteId);
            if (!payment) throw fail('El monto cambió. Vuelve a elegir las cuotas.', 409);
            if (payment.status === 'registered') return { result: 'paid' };
            if (payment.status !== 'charged') {
                const request = { secretKey: keys.secretKey, email, amount: Math.round(payment.amount * 100), orderId: quoteId, account };
                const previous = await culqi.findPaid(request);
                await store.saveBillingPayment(quoteId, { status: 'charging', email });
                const charge = previous ? { status: 'paid', id: previous.id } : await culqi.charge({
                    ...request, token, currency: payment.currency, deviceId: deviceId || null,
                    description: 'Plan Creceidea',
                    authentication3DS: authentication3DS && typeof authentication3DS === 'object' ? authentication3DS : null,
                });
                if (charge.status !== 'paid') return { result: charge.status };
                Object.assign(payment, { status: 'charged', chargeId: charge.id });
                await store.saveBillingPayment(quoteId, { status: 'charged', chargeId: charge.id });
            }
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

    return { summary, quote, pay, document, link, account: (email) => store.findAccount(email), customers: (search) => erp.customers(search) };
}

module.exports = { createBilling };
