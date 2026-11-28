import "@testing-library/jest-dom/vitest";

// jsdom lacks ResizeObserver (used by Recharts and Radix).
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= ResizeObserverStub as unknown as typeof ResizeObserver;
