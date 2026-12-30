const User = require('../models/User');
const BillingPayment = require('../models/BillingPayment');

const isId = (value) => /^[a-f0-9]{24}$/i.test(value);
const plain = (value) => value && (value.toObject ? value.toObject() : value);
const byEmail = (email) => User.findOne({ email: String(email) });

const store = {
  userExists: async (id) => isId(id) && Boolean(await User.exists({ _id: id })),
  getProfile: async (id) => plain((await User.findById(id).select('billingProfile'))?.billingProfile) || null,
  saveProfile: async (id, profile) => { await User.updateOne({ _id: id }, { billingProfile: profile }); },

  getBillingLink: async (id) => plain((await User.findById(id).select('erpCustomer'))?.erpCustomer) || null,

  /** La cuenta que ve la plataforma al buscarla por correo. */
  async findAccount(email) {
    const user = await byEmail(email).select('email billingProfile erpCustomer');
    return user && { email: user.email, profile: plain(user.billingProfile) || null, customer: plain(user.erpCustomer) || null };
  },
  async saveCustomer(email, customer) {
    await User.updateOne({ email: String(email) }, customer ? { erpCustomer: customer } : { $unset: { erpCustomer: 1 } });
  },

  getBillingPayment: async (account, quoteId) => plain(await BillingPayment.findOne({ account, quoteId })),
  pendingBillingPayments: async (account) => (await BillingPayment.find({ account, status: { $in: ['charging', 'charged'] } })).map(plain),
  saveBillingPayment: async (quoteId, value) => { await BillingPayment.updateOne({ quoteId }, value, { upsert: true }); }
};

module.exports = { store };
