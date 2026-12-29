/**
 * JK Panel Shop — SAFE, OFFLINE supplier-routing demo.
 * This module uses fictional products, in-memory stock, and fake delivery refs.
 * It does not contact any supplier, process payments, or issue real product keys.
 */

const DEMO_SUPPLIERS = Object.freeze([
  {
    id: "demo-supplier-a",
    name: "Demo Supplier A",
    products: [
      { sku: "CLOUD_STORAGE_30D", name: "Cloud Storage — 30 days", price: 49, stock: 8 },
      { sku: "DESIGN_CREDITS_100", name: "Design Credits — 100", price: 79, stock: 5 },
    ],
  },
  {
    id: "demo-supplier-b",
    name: "Demo Supplier B",
    products: [
      { sku: "CLOUD_STORAGE_30D", name: "Cloud Storage — 30 days", price: 42, stock: 3 },
      { sku: "DESIGN_CREDITS_100", name: "Design Credits — 100", price: 85, stock: 9 },
    ],
  },
]);

function createDemoRouter(sourceSuppliers = DEMO_SUPPLIERS) {
  const suppliers = sourceSuppliers.map((supplier) => ({
    ...supplier,
    products: supplier.products.map((product) => ({ ...product })),
  }));
  const orders = new Map();

  function getQuotes(sku, quantity = 1) {
    if (!Number.isInteger(quantity) || quantity < 1) {
      throw new Error("quantity must be a positive integer");
    }

    return suppliers
      .flatMap((supplier) =>
        supplier.products
          .filter((product) => product.sku === sku)
          .map((product) => ({
            supplierId: supplier.id,
            supplierName: supplier.name,
            sku: product.sku,
            productName: product.name,
            unitPrice: product.price,
            totalPrice: Number((product.price * quantity).toFixed(2)),
            stock: product.stock,
            available: product.stock >= quantity,
          }))
      )
      .sort((a, b) => a.unitPrice - b.unitPrice || a.supplierId.localeCompare(b.supplierId));
  }

  function placeDemoOrder({ orderId, sku, quantity = 1 }) {
    if (typeof orderId !== "string" || !orderId.trim()) {
      throw new Error("orderId is required");
    }
    if (typeof sku !== "string" || !sku.trim()) {
      throw new Error("sku is required");
    }

    const normalizedId = orderId.trim();
    const request = { sku, quantity };
    const previous = orders.get(normalizedId);

    if (previous) {
      if (previous.request.sku !== request.sku || previous.request.quantity !== request.quantity) {
        throw new Error("orderId already exists with a different request");
      }
      return { ...previous.response, duplicate: true };
    }

    const selected = getQuotes(sku, quantity).find((quote) => quote.available);
    if (!selected) {
      throw new Error("No demo supplier has enough stock for this product");
    }

    const supplier = suppliers.find((item) => item.id === selected.supplierId);
    const product = supplier.products.find((item) => item.sku === sku);
    product.stock -= quantity;

    const response = {
      status: "success",
      mode: "DEMO_ONLY",
      orderId: normalizedId,
      supplier: selected.supplierName,
      sku,
      quantity,
      total: selected.totalPrice,
      currency: "INR",
      delivery: {
        status: "simulated",
        reference: `DEMO-DELIVERY-${normalizedId}`,
      },
      duplicate: false,
    };

    orders.set(normalizedId, { request, response });
    return { ...response };
  }

  return {
    listQuotes: getQuotes,
    placeDemoOrder,
    getOrder: (orderId) => {
      const entry = orders.get(orderId);
      return entry ? { ...entry.response } : null;
    },
  };
}

if (require.main === module) {
  const router = createDemoRouter();
  console.log("JK Panel Shop — OFFLINE supplier routing demo");
  console.log("\nQuotes for CLOUD_STORAGE_30D:");
  console.table(router.listQuotes("CLOUD_STORAGE_30D"));
  console.log("\nSimulated order:");
  console.log(
    JSON.stringify(
      router.placeDemoOrder({
        orderId: "TEST-1001",
        sku: "CLOUD_STORAGE_30D",
        quantity: 1,
      }),
      null,
      2
    )
  );
  console.log("\nNo live API calls or real purchases were made.");
}

module.exports = { DEMO_SUPPLIERS, createDemoRouter };
