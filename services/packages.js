// Paquetes de respuestas del chatbot: la plataforma los edita y el cobro toma el precio de aquí.
const DEFAULT_PACKAGES = [
    { credits: 1000, price: 29, currency: 'S/' },
    { credits: 5000, price: 119, currency: 'S/' },
    { credits: 10000, price: 199, currency: 'S/' },
];

// Entre 1 y 6, sin repetir cantidades. Devuelve null si algo no cuadra.
function cleanPackages(list) {
    if (!Array.isArray(list) || !list.length || list.length > 6) return null;
    const clean = list.map((item) => ({ credits: Number(item?.credits), price: Math.round(Number(item?.price) * 100) / 100, currency: 'S/' }));
    const valid = clean.every((item) => Number.isInteger(item.credits) && item.credits > 0 && item.credits <= 1000000 && item.price >= 3 && item.price <= 100000);
    return valid && new Set(clean.map((item) => item.credits)).size === clean.length ? clean.sort((a, b) => a.credits - b.credits) : null;
}

module.exports = { DEFAULT_PACKAGES, cleanPackages };
