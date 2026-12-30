const mongoose = require('mongoose');

// Todo cobro (cuotas y paquetes de respuestas): permite no cobrar dos veces y registrar en el ERP lo que quedó pendiente.
const schema = new mongoose.Schema({
  account: { type: String, required: true, index: true },
  quoteId: { type: String, required: true, unique: true },
  customerId: String,
  // Las cuotas vienen del ERP; los paquetes se venden aquí y se entregan al chatbot.
  kind: { type: String, enum: ['installment', 'answers'], default: 'installment' },
  domain: String,
  credits: Number,
  deliveredAt: Date,
  invoiceId: String,
  invoiceNumber: String,
  amount: Number,
  currency: String,
  status: { type: String, enum: ['quoted', 'charging', 'charged', 'registered'], default: 'quoted' },
  email: String,
  chargeId: String,
  error: String
}, { timestamps: true });

module.exports = mongoose.model('BillingPayment', schema, 'billing_payments');
