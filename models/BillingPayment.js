const mongoose = require('mongoose');

// Cada intento de cobro: permite no cobrar dos veces y registrar en el ERP lo que quedó pendiente.
const schema = new mongoose.Schema({
  account: { type: String, required: true, index: true },
  quoteId: { type: String, required: true, unique: true },
  customerId: String,
  amount: Number,
  currency: String,
  status: { type: String, enum: ['quoted', 'charging', 'charged', 'registered'], default: 'quoted' },
  email: String,
  chargeId: String,
  error: String
}, { timestamps: true });

module.exports = mongoose.model('BillingPayment', schema, 'billing_payments');
