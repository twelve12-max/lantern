// QR helpers. Both libraries are vendored and loaded lazily, only when the manual-connect dialog needs them.

let qrModulePromise = null;
let jsQrPromise = null;

async function loadQrGenerator() {
  if (!qrModulePromise) qrModulePromise = import('../vendor/qrcode.mjs').then((mod) => mod.default);
  return qrModulePromise;
}

function loadJsQr() {
  if (typeof globalThis.jsQR === 'function') return Promise.resolve(globalThis.jsQR);
  if (!jsQrPromise) {
    jsQrPromise = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = '../vendor/jsQR.min.js';
      script.async = true;
      script.onload = () => {
        if (typeof globalThis.jsQR === 'function') resolve(globalThis.jsQR);
        else reject(new Error('QR scanner failed to initialize.'));
      };
      script.onerror = () => reject(new Error('QR scanner could not be loaded.'));
      document.head.append(script);
    });
  }
  return jsQrPromise;
}

/** Render text as a compact GIF data URL. Throws a readable error if the payload does not fit in a QR code. */
export async function makeQrDataUrl(text, { cellSize = 5, margin = 3 } = {}) {
  const qrcode = await loadQrGenerator();
  try {
    const qr = qrcode(0, 'L');
    qr.addData(text, 'Byte');
    qr.make();
    return { dataUrl: qr.createDataURL(cellSize, margin), modules: qr.getModuleCount() };
  } catch {
    throw new Error('This code is too large for a QR code. Copy and paste the text code instead.');
  }
}

export async function decodeQrFromCanvas(canvas) {
  const jsQR = await loadJsQr();
  const context = canvas.getContext('2d', { willReadFrequently: true });
  const image = context.getImageData(0, 0, canvas.width, canvas.height);
  const result = jsQR(image.data, image.width, image.height, { inversionAttempts: 'attemptBoth' });
  return result?.data || null;
}

/** Continuously scan frames from a video element. Returns a stop() function. */
export async function startVideoQrScanner(video, onCode) {
  const jsQR = await loadJsQr();
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  let stopped = false;
  let raf = 0;
  let lastScan = 0;
  const tick = (time) => {
    if (stopped) return;
    raf = requestAnimationFrame(tick);
    if (time - lastScan < 110) return;
    lastScan = time;
    const width = video.videoWidth;
    const height = video.videoHeight;
    if (!width || !height || video.readyState < 2) return;
    const scale = Math.min(1, 720 / Math.max(width, height));
    const w = Math.max(1, Math.round(width * scale));
    const h = Math.max(1, Math.round(height * scale));
    if (canvas.width !== w) canvas.width = w;
    if (canvas.height !== h) canvas.height = h;
    context.drawImage(video, 0, 0, w, h);
    let image;
    try {
      image = context.getImageData(0, 0, w, h);
    } catch {
      return;
    }
    const result = jsQR(image.data, w, h, { inversionAttempts: 'dontInvert' });
    if (result?.data) {
      stopped = true;
      cancelAnimationFrame(raf);
      onCode(result.data);
    }
  };
  raf = requestAnimationFrame(tick);
  return () => {
    stopped = true;
    cancelAnimationFrame(raf);
  };
}
