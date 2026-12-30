const mongoose = require('mongoose');
const User = require('../models/User');
const BillingPayment = require('../models/BillingPayment');
const BillingSettings = require('../models/BillingSettings');

const isId = (value) => /^[a-f0-9]{24}$/i.test(value);
const plain = (value) => value && (value.toObject ? value.toObject() : value);
const byEmail = (email) => User.findOne({ email: String(email) });

const store = {
  userExists: async (id) => isId(id) && Boolean(await User.exists({ _id: id })),
  getProfile: async (id) => plain((await User.findById(id).select('billingProfile'))?.billingProfile) || null,
  saveProfile: async (id, profile) => { await User.updateOne({ _id: id }, { billingProfile: profile }); },

  getBillingLink: async (id) => plain((await User.findById(id).select('erpCustomer'))?.erpCustomer) || null,

  getDomainOwner: async (domain) => {
    const found = await mongoose.connection.db.collection('domains').findOne({ domain: String(domain) });
    const id = String(found?.userID || '');
    return isId(id) ? id : null;
  },
  async getSuspensionData(id) {
    const user = await User.findById(id).select('erpCustomer suspensionExemption');
    return { customer: plain(user?.erpCustomer) || null, exemption: user?.suspensionExemption || null };
  },
  async saveExemption(email, reason) {
    await User.updateOne({ email: String(email) }, reason ? { suspensionExemption: reason } : { $unset: { suspensionExemption: 1 } });
  },

  /** La cuenta que ve la plataforma al buscarla por correo. */
  async findAccount(email) {
    const user = await byEmail(email).select('email billingProfile erpCustomer suspensionExemption');
    return user && { email: user.email, profile: plain(user.billingProfile) || null, customer: plain(user.erpCustomer) || null, exemption: user.suspensionExemption || null };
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
