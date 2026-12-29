const test = require("node:test");
const assert = require("node:assert/strict");
const { createDemoRouter } = require("./supplier-routing-demo");

test("selects the cheapest supplier with enough stock", () => {
  const router = createDemoRouter();
  const quotes = router.listQuotes("CLOUD_STORAGE_30D");
  assert.equal(quotes[0].supplierId, "demo-supplier-b");
  const order = router.placeDemoOrder({
    orderId: "TEST-CHEAPEST",
    sku: "CLOUD_STORAGE_30D",
  });
  assert.equal(order.supplier, "Demo Supplier B");
  assert.equal(order.total, 42);
  assert.equal(order.mode, "DEMO_ONLY");
});

test("skips a cheaper supplier when its stock is insufficient", () => {
  const router = createDemoRouter([
    { id: "cheap", name: "Cheap", products: [{ sku: "X", name: "X", price: 1, stock: 0 }] },
    { id: "available", name: "Available", products: [{ sku: "X", name: "X", price: 2, stock: 4 }] },
  ]);
  const order = router.placeDemoOrder({ orderId: "TEST-STOCK", sku: "X", quantity: 2 });
  assert.equal(order.supplier, "Available");
  assert.equal(order.total, 4);
});

test("returns the same result for a repeated order ID without deducting stock twice", () => {
  const router = createDemoRouter();
  const request = { orderId: "TEST-IDEMPOTENT", sku: "CLOUD_STORAGE_30D", quantity: 1 };
  const first = router.placeDemoOrder(request);
  const second = router.placeDemoOrder(request);
  assert.equal(second.duplicate, true);
  assert.equal(second.delivery.reference, first.delivery.reference);
  assert.equal(router.listQuotes("CLOUD_STORAGE_30D").find((q) => q.supplierId === first.supplier.toLowerCase().replaceAll(" ", "-")).stock, undefined);
});

test("rejects reuse of an order ID with different request data", () => {
  const router = createDemoRouter();
  router.placeDemoOrder({ orderId: "TEST-CONFLICT", sku: "CLOUD_STORAGE_30D" });
  assert.throws(
    () => router.placeDemoOrder({ orderId: "TEST-CONFLICT", sku: "DESIGN_CREDITS_100" }),
    /different request/
  );
});
