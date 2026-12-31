const test = require('node:test');
const assert = require('node:assert');
const { createSuspension } = require('../services/suspension');

const setup = ({ stores, overdue = ['c1'], exempt = [], charged = [], erpFails = false }) => {
    const saved = [];
    let calls = 0;
    const suspension = createSuspension({
        store: {
            assignBusinesses: async () => {},
            listBilledStores: async () => stores,
            exemptBusinesses: async () => exempt,
            accountsWithChargedInstallments: async () => charged,
            saveStatuses: async (changes) => saved.push(...changes.map((item) => `${item.domain}:${item.status}`)),
        },
        erp: { isConfigured: () => true, overdue: async () => { calls += 1; if (erpFails) throw new Error('caído'); return { contractIds: overdue }; } },
    });
    return { suspension, saved, calls: () => calls };
};
const shop = (domain, contractId, over = {}) => ({ domain, contractId, businessId: { toString: () => `b-${domain}` }, userID: `u-${domain}`, ...over });

test('con una sola consulta suspende la morosa y reactiva la que pagó, sin tocar el resto', async () => {
    const { suspension, saved, calls } = setup({
        stores: [shop('debe.pe', 'c1'), shop('aldia.pe', 'c2'), shop('pago.pe', 'c3', { status: 'suspended' }), shop('sincontrato.pe', null, { status: 'suspended' })],
    });
    await suspension.sync();
    assert.deepStrictEqual(saved, ['debe.pe:suspended', 'pago.pe:active', 'sincontrato.pe:active']);
    assert.strictEqual(calls(), 1);
    await suspension.syncIfStale();
    assert.strictEqual(calls(), 1);
});

test('no suspende exonerada ni con el cobro en trámite, y si el ERP falla no toca nada', async () => {
    for (const options of [{ exempt: ['b-debe.pe'] }, { charged: ['u-debe.pe'] }]) {
        const { suspension, saved } = setup({ stores: [shop('debe.pe', 'c1')], ...options });
        await suspension.sync();
        assert.deepStrictEqual(saved, []);
    }
    const broken = setup({ stores: [shop('debe.pe', 'c1', { status: 'suspended' })], erpFails: true });
    await assert.rejects(broken.suspension.sync());
    await broken.suspension.refresh();
    assert.deepStrictEqual(broken.saved, []);
});
