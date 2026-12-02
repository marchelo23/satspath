import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';

type Env = {
  Bindings: {
    CLN_REST_ORIGIN?: string;
    CLN_FETCHINVOICE_RUNE?: string;
  };
};

const app = new Hono<Env>();
const offerEncoding = /^lno(?:t|b|s)?1[023456789acdefghjklmnpqrstuvwxyz]+(?:\+[\t\n\v\f\r ]*[023456789acdefghjklmnpqrstuvwxyz]+)*$/;
const invoiceEncoding = /^lni(?:t|b|s)?1[023456789acdefghjklmnpqrstuvwxyz]+$/;
const maxMillisats = 2_100_000_000_000_000_000n;
const maxResponseBytes = 50 * 1024;

app.use('/*', cors());
app.get('/', (c) => c.text('SatsPath BOLT12 Proxy'));

function parseAmount(values: string[], multiplier: bigint): bigint | null {
  if (values.length !== 1 || !/^[1-9][0-9]{0,18}$/.test(values[0])) return null;
  const millisats = BigInt(values[0]) * multiplier;
  return millisats <= maxMillisats ? millisats : null;
}

function fetchInvoiceUrl(origin: string | undefined): URL | null {
  if (!origin) return null;
  try {
    const url = new URL(origin);
    if (url.protocol !== 'https:' || url.username || url.password
      || url.pathname !== '/' || url.search || url.hash) return null;
    return new URL('/v1/fetchinvoice', url);
  } catch {
    return null;
  }
}

async function readInvoice(response: Response): Promise<string> {
  if (!response.body) throw new Error('missing body');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  let size = 0;
  let json = '';
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maxResponseBytes) throw new Error('response too large');
      json += decoder.decode(chunk.value, { stream: true });
    }
    const data: unknown = JSON.parse(json + decoder.decode());
    const invoice = data && typeof data === 'object' && 'invoice' in data
      ? data.invoice : undefined;
    if (typeof invoice !== 'string' || !invoiceEncoding.test(invoice)) {
      throw new Error('invalid BOLT12 invoice encoding');
    }
    return invoice;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function resolveInvoice(c: Context<Env>, offers: string[], millisats: bigint | null) {
  const offer = offers[0]?.trim();
  const lowerOffer = offer?.toLowerCase();
  if (offers.length !== 1 || !offer || offers[0].length > 4096 || !lowerOffer
    || (offer !== lowerOffer && offer !== offer.toUpperCase()) || !offerEncoding.test(lowerOffer)) {
    return c.json({ error: 'invalid_offer' }, 400);
  }
  if (millisats === null) return c.json({ error: 'invalid_amount' }, 400);

  const url = fetchInvoiceUrl(c.env?.CLN_REST_ORIGIN);
  const rune = c.env?.CLN_FETCHINVOICE_RUNE;
  if (!url || !rune) {
    return c.json({ error: 'backend_unavailable' }, 503);
  }

  const signal = AbortSignal.timeout(8500);
  try {
    const response = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json', Rune: rune },
      body: JSON.stringify({
        offer: lowerOffer.replace(/\+[\t\n\v\f\r ]*/g, ''),
        amount_msat: `${millisats}msat`,
        timeout: 7,
      }),
      signal,
    });
    if (!response.ok) return c.json({ error: 'backend_rejected' }, 502);

    const invoice = await readInvoice(response);
    return c.json({ invoice });
  } catch {
    return signal.aborted
      ? c.json({ error: 'backend_timeout' }, 504)
      : c.json({ error: 'invalid_backend_response' }, 502);
  }
}

function resolveMillisatRequest(c: Context<Env>) {
  const query = new URL(c.req.url).searchParams;
  return resolveInvoice(c, query.getAll('offer'), parseAmount(query.getAll('amount_msats'), 1n));
}

app.get('/invoice', resolveMillisatRequest);
// The original WASM default included /resolve in its configurable base URL.
app.get('/resolve/invoice', resolveMillisatRequest);

app.get('/resolve/:offer', (c) => {
  const query = new URL(c.req.url).searchParams;
  return resolveInvoice(c, [c.req.param('offer')], parseAmount(query.getAll('amount'), 1000n));
});

export default app;
