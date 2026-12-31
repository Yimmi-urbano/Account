const express = require('express');
const { createRequireUser } = require('../middleware/requireUser');
const { createPlatformAuth } = require('../middleware/platformAuth');
const { createBilling } = require('../services/billing');
const { createCulqi, environmentOf } = require('../services/culqi');
const { createErp } = require('../services/erp');
const { createChatbot, createDomains, createGrants } = require('../services/chatbot');
const { createSuspension } = require('../services/suspension');
const { createStores } = require('../services/stores');
const { DEFAULT_PACKAGES, cleanPackages } = require('../services/packages');

const clean = (value, max) => String(value ?? '').trim().slice(0, max);
const invalid = (message) => Object.assign(new Error(message), { statusCode: 400 });

function readProfile(body) {
  const profile = {
    tipoDoc: body.tipoDoc === '1' ? '1' : '6',
    numDoc: clean(body.numDoc, 11),
    razonSocial: clean(body.razonSocial, 200),
    direccion: clean(body.direccion, 250),
    email: clean(body.email, 120).toLowerCase()
  };
  if (!new RegExp(profile.tipoDoc === '6' ? '^\\d{11}$' : '^\\d{8}$').test(profile.numDoc)) throw invalid(profile.tipoDoc === '6' ? 'El RUC tiene 11 dígitos.' : 'El DNI tiene 8 dígitos.');
  if (!profile.razonSocial) throw invalid('Escribe el nombre o razón social.');
  if (profile.email && !/^[^@\s]+@[^@\s]+$/.test(profile.email)) throw invalid('El correo no es válido.');
  return profile;
}

function billingRouter({ store = require('../services/store').store, fetcher = fetch, env = process.env } = {}) {
  const culqiKeys = async () => {
    const publicKey = env.CULQI_PUBLIC_KEY;
    const secretKey = env.CULQI_SECRET_KEY;
    return environmentOf(publicKey, secretKey) ? { publicKey, secretKey } : null;
  };
  const erp = createErp({ url: () => env.ERP_API_URL, key: () => env.ERP_INTEGRATION_KEY, fetcher });
  const packages = async () => {
    const saved = await store.getPackages();
    return saved.length ? saved : DEFAULT_PACKAGES;
  };
  const grants = createGrants({ secret: () => env.JWT_SECRET });
  const chatbot = createChatbot({ url: () => env.CHATBOT_API_URL || 'https://api-chatbot.creceidea.pe/api/chatbot', grants, fetcher });
  const ownsDomain = createDomains({ url: () => env.DOMAINS_API_URL || 'https://api-domain.creceidea.pe/domains/my/domain', fetcher });
  const billing = createBilling({ store, erp, culqi: createCulqi({ fetcher }), culqiKeys, chatbot, packages });

  const suspension = createSuspension({ store, erp });
  const stores = createStores({ store, erp, billing, suspension });
  const user = createRequireUser({ store, secret: env.JWT_SECRET });
  const platform = createPlatformAuth({ adminKey: env.PLATFORM_ADMIN_KEY });
  const handle = (action) => async (req, res) => {
    try {
      await action(req, res);
    } catch (error) {
      if (!error.statusCode) console.error('Facturación:', error.message);
      res.status(error.statusCode || 500).json({ status: false, message: error.statusCode ? error.message : 'No fue posible completar la operación.' });
    }
  };
  const reply = (action) => handle(async (req, res) => res.json({ status: true, data: await action(req) }));
  const router = express.Router();

  router.get('/profile', user, reply((req) => store.getProfile(req.account)));
  router.put('/profile', user, reply(async (req) => {
    const profile = readProfile(req.body || {});
    await store.saveProfile(req.account, profile);
    return profile;
  }));

  router.get('/billing', user, reply((req) => billing.summary(req.account)));
  router.get('/billing/documents/:chargeId', user, handle(async (req, res) => {
    const pdf = await billing.document(req.account, req.params.chargeId);
    res.type('application/pdf').send(pdf);
  }));
  // /bill prepara el cobro de las cuotas elegidas; /bill/pay recibe el token de Culqi.
  router.post('/bill', user, reply((req) => billing.quote(req.account, req.body || {})));
  router.post('/bill/pay', user, reply(async (req) => {
    const result = await billing.pay(req.account, req.body || {});
    await suspension.refresh();
    return result;
  }));

  // Solo dice si la tienda está suspendida, nunca el motivo ni la deuda.
  router.get('/store-status', reply(async (req) => ({ suspended: (await store.getStore(clean(req.query.domain, 120).toLowerCase()))?.status === 'suspended' })));
  // La llama una tarea programada: los días de atraso pasan sin que nadie avise.
  router.get('/suspension/sync', reply(async () => {
    const { checked, changed } = await suspension.syncIfStale();
    return { checked, changed: changed.length };
  }));

  // Paquetes de respuestas del chatbot.
  router.get('/chatbot/packages', user, reply((req) => billing.offer(req.account)));
  router.post('/chatbot/purchase', user, reply(async (req) => {
    const domain = clean(req.body?.domain, 120).toLowerCase();
    await ownsDomain(req.headers.authorization, domain);
    return billing.buy(req.account, domain, req.body || {});
  }));
  router.get('/billing/purchases/:id/pdf', user, handle(async (req, res) => {
    res.type('application/pdf').send(await billing.purchaseDocument(req.account, req.params.id));
  }));
  // El chatbot confirma aquí que el permiso que recibió lo firmó este servicio.
  router.post('/billing/grants/verify', reply(async (req) => grants.read(req.body?.token)));

  router.get('/admin/billing/packages', platform, reply(() => packages()));
  router.put('/admin/billing/packages', platform, reply(async (req) => {
    const list = cleanPackages(req.body?.packages);
    if (!list) throw invalid('Revisa los planes: de 1 a 6, cantidades distintas y precio desde S/ 3.');
    await store.savePackages(list);
    return list;
  }));

  router.get('/admin/billing/customers', platform, reply((req) => billing.customers(clean(req.query.search, 80))));
  router.get('/admin/billing/account', platform, reply((req) => stores.account(clean(req.query.email, 120))));
  router.put('/admin/billing/account', platform, reply((req) => stores.link(clean(req.body?.email, 120), req.body || {})));
  router.put('/admin/billing/store', platform, reply((req) => stores.assign(clean(req.body?.email, 120), clean(req.body?.domain, 120).toLowerCase(), clean(req.body?.contractId, 40))));
  router.put('/admin/billing/exemption', platform, reply((req) => stores.exempt(clean(req.body?.email, 120), clean(req.body?.reason, 200))));
  return router;
}

module.exports = { billingRouter };
