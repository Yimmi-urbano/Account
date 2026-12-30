const jwt = require('jsonwebtoken');

/** La cuenta sale del token del login, nunca de lo que envíe el navegador. */
function createRequireUser({ store, secret }) {
  return async (req, res, next) => {
    const token = String(req.headers.authorization || '').match(/^Bearer (.+)$/)?.[1];
    let id = null;
    try {
      id = token && jwt.verify(token, secret ?? process.env.JWT_SECRET).id;
    } catch {
      id = null;
    }
    try {
      if (!id || !await store.userExists(id)) return res.status(401).json({ status: false, message: 'Tu sesión venció. Vuelve a ingresar.' });
    } catch {
      return res.status(502).json({ status: false, message: 'No fue posible validar tu sesión.' });
    }
    req.account = String(id);
    return next();
  };
}

module.exports = { createRequireUser };
