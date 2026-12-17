// Tiny synchronous/async event bus shared by signaling, WebRTC, and UI code.
export class Emitter {
  #listeners = new Map();

  on(type, handler) {
    if (typeof handler !== 'function') throw new TypeError('Listener must be a function.');
    let set = this.#listeners.get(type);
    if (!set) {
      set = new Set();
      this.#listeners.set(type, set);
    }
    set.add(handler);
    return () => this.off(type, handler);
  }

  off(type, handler) {
    const set = this.#listeners.get(type);
    if (!set) return;
    set.delete(handler);
    if (set.size === 0) this.#listeners.delete(type);
  }

  emit(type, detail) {
    const set = this.#listeners.get(type);
    if (!set) return;
    for (const handler of [...set]) {
      try {
        const result = handler(detail);
        if (result && typeof result.catch === 'function') {
          result.catch((error) => console.error(`[lantern] ${type} listener failed`, error));
        }
      } catch (error) {
        console.error(`[lantern] ${type} listener failed`, error);
      }
    }
  }

  async emitAsync(type, detail) {
    const set = this.#listeners.get(type);
    if (!set) return;
    for (const handler of [...set]) await handler(detail);
  }

  removeAll() {
    this.#listeners.clear();
  }
}
