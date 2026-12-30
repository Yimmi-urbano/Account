const test = require('node:test');
const assert = require('node:assert');
const { createSuspension, isOverdue } = require('../services/suspension');

const now = new Date('2026-12-30T17:00:00Z');
const statement = (dueDate, over = {}, status = 'active') => ({ contracts: [{ contract: { status }, schedule: [{ status: 'planned', total: 25, balance: 25, dueDate, ...over }] }] });

test('suspende solo pasados 5 días de una cuota sin pagar en un contrato aceptado', () => {
    assert.strictEqual(isOverdue(statement('2026-12-25T12:00:00Z'), now), false);
    assert.strictEqual(isOverdue(statement('2026-12-24T12:00:00Z'), now), true);
    assert.strictEqual(isOverdue(statement('2026-11-30T12:00:00Z', { status: 'paid', balance: 0 }), now), false);
    assert.strictEqual(isOverdue(statement('2026-11-30T12:00:00Z', {}, 'sent'), now), false);
});

test('nunca suspende sin contrato, exonerada, con el cobro en trámite o si el ERP falla', async () => {
    const run = async ({ customer = { customerId: 'c' }, exemption = null, open = [], erpFails = false }) => createSuspension({
        now: () => now,
        store: { getDomainOwner: async () => 'u', getSuspensionData: async () => ({ customer, exemption }), pendingBillingPayments: async () => open },
        erp: { isConfigured: () => true, statement: async () => { if (erpFails) throw new Error('caído'); return statement('2026-11-30T12:00:00Z'); } },
    }).suspended('demo.pe');

    assert.strictEqual(await run({}), true);
    assert.strictEqual(await run({ customer: null }), false);
    assert.strictEqual(await run({ exemption: 'De por vida' }), false);
    assert.strictEqual(await run({ open: [{ status: 'charged' }] }), false);
    assert.strictEqual(await run({ erpFails: true }), false);
});
