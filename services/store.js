const mongoose = require('mongoose');
const User = require('../models/User');
const BillingPayment = require('../models/BillingPayment');
const BillingSettings = require('../models/BillingSettings');
const Business = require('../models/Business');

const isId = (value) => /^[a-f0-9]{24}$/i.test(value);
const plain = (value) => value && (value.toObject ? value.toObject() : value);
const byEmail = (email) => User.findOne({ email: String(email) });
const domains = () => mongoose.connection.db.collection('domains');

const store = {
  userExists: async (id) => isId(id) && Boolean(await User.exists({ _id: id })),
  getProfile: async (id) => plain((await User.findById(id).select('billingProfile'))?.billingProfile) || null,
  saveProfile: async (id, profile) => { await User.updateOne({ _id: id }, { billingProfile: profile }); },

  getBillingLink: async (id) => plain((await User.findById(id).select('erpCustomer'))?.erpCustomer) || null,

  // Las tiendas viven en `domains`, que escribe api-domain; aquí solo se agregan negocio, contrato y estado.
  getStore: async (domain) => domains().findOne({ domain: String(domain) }),
  listStoresOf: async (userID) => domains().find({ userID: String(userID) }).toArray(),
  listBilledStores: async () => (await domains().find({ $or: [{ contractId: { $type: 'string' } }, { status: 'suspended' }] }).toArray()),
  findStoreByContract: async (contractId) => domains().findOne({ contractId: String(contractId) }),
  saveContract: async (domain, contractId) => {
    await domains().updateOne({ domain: String(domain) }, contractId ? { $set: { contractId } } : { $unset: { contractId: 1 } });
  },
  saveStatuses: async (changes, at) => {
    await domains().bulkWrite(changes.map(({ domain, status }) => ({ updateOne: { filter: { domain }, update: { $set: { status, statusUpdatedAt: at } } } })));
  },

  /** Toda tienda pertenece a un negocio: las que aún no lo tienen reciben el de su dueño. */
  async assignBusinesses() {
    const orphans = await domains().find({ businessId: { $exists: false }, userID: { $type: 'string' } }).toArray();
    for (const item of orphans) {
      let business = await Business.findOne({ ownerId: item.userID });
      if (!business) {
        const [user, config] = await Promise.all([
          isId(item.userID) ? User.findById(item.userID).select('billingProfile') : null,
          mongoose.connection.db.collection('configuration').findOne({ domain: item.domain }, { projection: { title: 1 } })
        ]);
        business = await Business.create({ ownerId: item.userID, name: user?.billingProfile?.razonSocial || config?.title || item.domain });
      }
      await domains().updateOne({ _id: item._id }, { $set: { businessId: String(business._id) } });
    }
  },
  listBusinessesOf: async (ownerId) => (await Business.find({ ownerId: String(ownerId) })).map(plain),
  exemptBusinesses: async () => (await Business.distinct('_id', { exemption: { $type: 'string' } })).map(String),
  saveExemption: async (ownerId, reason) => {
    await Business.updateMany({ ownerId: String(ownerId) }, reason ? { exemption: reason } : { $unset: { exemption: 1 } });
  },
  accountsWithChargedInstallments: async () => (await BillingPayment.distinct('account', { status: 'charged', kind: { $ne: 'answers' } })).map(String),

  /** La cuenta que ve la plataforma al buscarla por correo. */
  async findAccount(email) {
    const user = await byEmail(email).select('email billingProfile erpCustomer');
    return user && { id: String(user._id), email: user.email, profile: plain(user.billingProfile) || null, customer: plain(user.erpCustomer) || null };
  },
  async saveCustomer(email, customer) {
    await User.updateOne({ email: String(email) }, customer ? { erpCustomer: customer } : { $unset: { erpCustomer: 1 } });
  },

  getBillingPayment: async (account, quoteId) => plain(await BillingPayment.findOne({ account, quoteId })),
  // Sin cobro confirmado, sin registro en el ERP o sin respuestas entregadas.
  pendingBillingPayments: async (account) => (await BillingPayment.find({
    account,
    $or: [{ status: { $in: ['charging', 'charged'] } }, { kind: 'answers', status: 'registered', deliveredAt: null }]
  })).map(plain),
  saveBillingPayment: async (account, quoteId, value) => { await BillingPayment.updateOne({ account, quoteId }, value, { upsert: true }); },
  listPurchases: async (account) => (await BillingPayment.find({ account, kind: 'answers', status: { $in: ['charged', 'registered'] } })
    .sort({ createdAt: -1 }).limit(100)).map(plain),

  getPackages: async () => plain(await BillingSettings.findOne({ key: 'default' }))?.packages || [],
  savePackages: async (packages) => { await BillingSettings.updateOne({ key: 'default' }, { packages }, { upsert: true }); }
};

module.exports = { store };
