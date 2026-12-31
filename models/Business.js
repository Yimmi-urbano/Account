const mongoose = require('mongoose');

// El negocio dueño de una o varias tiendas. Cada tienda (dominio) guarda su businessId, contrato y estado.
const schema = new mongoose.Schema({
  name: { type: String, required: true },
  ownerId: { type: String, required: true, index: true },
  // Motivo por el que sus tiendas nunca se suspenden (gratuito, de por vida, acuerdo). Solo la plataforma.
  exemption: { type: String }
}, { timestamps: true });

module.exports = mongoose.model('Business', schema, 'businesses');
