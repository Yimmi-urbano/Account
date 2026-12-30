const mongoose = require('mongoose');

// Lo que la plataforma configura del cobro: los paquetes de respuestas en venta.
const schema = new mongoose.Schema({
  key: { type: String, required: true, unique: true },
  packages: [{ _id: false, credits: Number, price: Number, currency: String }]
}, { timestamps: true });

module.exports = mongoose.model('BillingSettings', schema, 'billing_settings');
