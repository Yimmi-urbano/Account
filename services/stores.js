// Lo que la plataforma ve y cambia de una cuenta: su negocio, sus tiendas y qué contrato cubre cada una.
const fail = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });

function createStores({ store, erp, billing, suspension }) {
    async function account(email) {
        const found = await billing.account(email);
        if (!found) return found;
        const owner = await store.findAccount(email);
        await store.assignBusinesses();
        const [stores, businesses, statement] = await Promise.all([
            store.listStoresOf(owner.id),
            store.listBusinessesOf(owner.id),
            owner.customer && erp.isConfigured() ? erp.statement(owner.customer.customerId) : null,
        ]);
        return {
            email: owner.email,
            profile: owner.profile,
            customer: owner.customer,
            exemption: businesses.find((item) => item.exemption)?.exemption || null,
            business: businesses[0]?.name || null,
            stores: stores.map((item) => ({ domain: item.domain, contractId: item.contractId || null, status: item.status || 'active' })),
            contracts: (statement?.contracts || []).map(({ contract }) => ({
                id: String(contract._id),
                number: contract.number,
                status: contract.status,
                name: (contract.components || []).map((item) => item.name).join(', '),
            })),
        };
    }

    return {
        account,
        async link(email, body) {
            const before = await store.findAccount(email);
            await billing.link(email, body);
            const after = await store.findAccount(email);
            // Los contratos eran del cliente anterior.
            if (before && before.customer?.customerId !== after.customer?.customerId) {
                for (const item of await store.listStoresOf(before.id)) await store.saveContract(item.domain, null);
                await suspension.refresh();
            }
            return account(email);
        },
        async assign(email, domain, contractId) {
            const current = await account(email);
            if (!current) throw fail('No hay una cuenta con ese correo.');
            if (!current.stores.some((item) => item.domain === domain)) throw fail('Esa tienda no es de esta cuenta.');
            if (contractId) {
                if (!current.contracts.some((item) => item.id === contractId)) throw fail('Ese contrato no es del cliente asignado.');
                const taken = await store.findStoreByContract(contractId);
                if (taken && taken.domain !== domain) throw fail(`Ese contrato ya cubre ${taken.domain}.`);
            }
            await store.saveContract(domain, contractId || null);
            await suspension.refresh();
            return account(email);
        },
        async exempt(email, reason) {
            const owner = await store.findAccount(email);
            if (!owner) throw fail('No hay una cuenta con ese correo.');
            await store.assignBusinesses();
            if (!(await store.listBusinessesOf(owner.id)).length) throw fail('Esa cuenta todavía no tiene una tienda.');
            await store.saveExemption(owner.id, reason);
            await suspension.refresh();
            return account(email);
        },
    };
}

module.exports = { createStores };
