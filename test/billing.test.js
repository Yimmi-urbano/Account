const test = require('node:test');
const assert = require('node:assert');
const express = require('express');
const jwt = require('jsonwebtoken');
const { billingRouter } = require('../routes/billing');

const id = (letter) => letter.repeat(24);
const ACCOUNT = id('1');
const OTHER = id('2');
const ADMIN = 'clave-de-plataforma-de-al-menos-32-caracteres';
const env = { JWT_SECRET: 'secreto', PLATFORM_ADMIN_KEY: ADMIN, ERP_API_URL: 'http://erp/api', ERP_INTEGRATION_KEY: 'k', CULQI_PUBLIC_KEY: 'pk_test_12345678', CULQI_SECRET_KEY: 'sk_test_12345678' };

const json = (body, status = 200) => new Response(JSON.stringify(body), { status });

async function setup(t, { registerFails = 0 } = {}) {
  const users = new Map([[ACCOUNT, { email: 'dueno@tienda.pe', erpCustomer: { customerId: id('a') } }], [OTHER, { email: 'otro@tienda.pe' }]]);
  const byEmail = (email) => [...users.values()].find((item) => item.email === email);
  const payments = new Map();
  const charges = [];
  const registered = [];
  let failures = registerFails;
  const store = {
    userExists: async (account) => users.has(account),
    getProfile: async (account) => users.get(account).billingProfile || null,
    saveProfile: async (account, profile) => { users.get(account).billingProfile = profile; },
    getBillingLink: async (account) => users.get(account).erpCustomer || null,
    findAccount: async (email) => { const user = byEmail(email); return user ? { email, customer: user.erpCustomer || null, profile: user.billingProfile || null } : null; },
    saveCustomer: async (email, customer) => { byEmail(email).erpCustomer = customer; },
    getBillingPayment: async (account, quoteId) => (payments.get(quoteId)?.account === account ? { ...payments.get(quoteId) } : null),
    pendingBillingPayments: async (account) => [...payments.values()].filter((item) => item.account === account && ['charging', 'charged'].includes(item.status)).map((item) => ({ ...item })),
    saveBillingPayment: async (quoteId, value) => { payments.set(quoteId, { ...payments.get(quoteId), ...value }); },
  };
  const fetcher = async (url, options = {}) => {
    if (url.startsWith('https://api.culqi.com')) {
      if (options.method !== 'POST') return json({ data: charges });
      const body = JSON.parse(options.body);
      charges.push({ id: 'chr_test_1', metadata: body.metadata, amount: body.amount, outcome: { type: 'venta_exitosa' } });
      return json({ object: 'charge', id: 'chr_test_1' });
    }
    if (url.endsWith('/quote')) return json({ ok: true, data: { _id: id('b'), total: 50, currency: 'PEN' } });
    if (url.endsWith('/payments')) {
      if (failures > 0) { failures -= 1; return json({ ok: false }, 500); }
      registered.push(JSON.parse(options.body));
      return json({ ok: true, data: {} });
    }
    return json({ ok: true, data: { customer: { razonSocial: 'Tienda SAC', numDoc: '20' }, contracts: [], payments: [] } });
  };
  const app = express();
  app.use(express.json());
  app.use('/api', billingRouter({ store, fetcher, env }));
  const server = app.listen(0);
  t.after(() => server.close());
  const call = async (path, { as = ACCOUNT, admin, method, body } = {}) => {
    const headers = { 'Content-Type': 'application/json', ...(admin ? { 'x-admin-key': admin } : { Authorization: `Bearer ${jwt.sign({ id: as }, env.JWT_SECRET)}` }) };
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api${path}`, { method: method || (body ? 'POST' : 'GET'), headers, body: body && JSON.stringify(body) });
    return { ...(await response.json()), code: response.status };
  };
  return { call, charges, registered };
}

const order = { contractId: id('c'), scheduleItemIds: [id('d')] };
const pay = { token: 'tkn_test_abc', email: 'dueno@tienda.pe', quoteId: id('b') };

test('cobra el monto del ERP una sola vez', async (t) => {
  const { call, charges, registered } = await setup(t);
  assert.strictEqual((await call('/bill', { body: order })).data.amount, 50);
  assert.strictEqual((await call('/bill/pay', { body: { ...pay, amount: 1 } })).data.result, 'paid');
  assert.strictEqual((await call('/bill/pay', { body: pay })).data.result, 'paid');
  assert.strictEqual(charges.length, 1);
  assert.strictEqual(charges[0].amount, 5000);
  assert.deepStrictEqual(registered, [{ quoteId: id('b'), chargeId: 'chr_test_1', amount: 50 }]);
});

test('si el ERP falla tras cobrar, no vuelve a cobrar y lo registra al consultar', async (t) => {
  const { call, charges, registered } = await setup(t, { registerFails: 2 });
  await call('/bill', { body: order });
  assert.strictEqual((await call('/bill/pay', { body: pay })).data.result, 'registering');
  assert.match((await call('/bill', { body: order })).message, /No vuelvas a pagar/);
  assert.strictEqual((await call('/billing')).data.pending, 0);
  assert.strictEqual(charges.length, 1);
  assert.strictEqual(registered.length, 1);
});

test('cada cuenta ve solo lo suyo y solo la plataforma asigna el cliente', async (t) => {
  const { call } = await setup(t);
  await call('/bill', { body: order });
  assert.strictEqual((await call('/billing', { as: OTHER })).data.linked, false);
  assert.strictEqual((await call('/bill/pay', { as: OTHER, body: pay })).code, 409);
  assert.strictEqual((await call('/billing', { as: id('9') })).code, 401);

  const profile = { tipoDoc: '6', numDoc: '20123456789', razonSocial: 'Otra SAC', customerId: id('a'), erpCustomer: { customerId: id('a') } };
  assert.strictEqual((await call('/profile', { as: OTHER, method: 'PUT', body: profile })).code, 200);
  assert.strictEqual((await call('/billing', { as: OTHER })).data.linked, false);
  assert.strictEqual((await call('/profile', { as: OTHER, method: 'PUT', body: { ...profile, numDoc: '1' } })).code, 400);

  const link = { email: 'otro@tienda.pe', customerId: id('a'), name: 'Tienda SAC', numDoc: '20' };
  assert.strictEqual((await call('/admin/billing/account', { method: 'PUT', body: link })).code, 401);
  assert.strictEqual((await call('/admin/billing/account', { admin: ADMIN, method: 'PUT', body: link })).code, 200);
  assert.strictEqual((await call('/billing', { as: OTHER })).data.linked, true);
});
