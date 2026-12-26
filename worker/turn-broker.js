const ALLOWED_ORIGINS = new Set([
  'https://sandeep-s01.github.io',
  'https://unidrop-turn.theanantastore.workers.dev'
]);

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';

    if (url.pathname === '/health') {
      return Response.json({ ok: true });
    }

    if (url.pathname !== '/turn-ws') {
      return new Response('Not found', { status: 404 });
    }

    if (!ALLOWED_ORIGINS.has(origin)) {
      return new Response('Forbidden origin', { status: 403 });
    }

    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response('Expected websocket', { status: 426 });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    ctx.waitUntil((async () => {
      try {
        const res = await fetch(
          `https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`,
          {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${env.TURN_KEY_API_TOKEN}`,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({ ttl: 3600 })
          }
        );
        if (!res.ok) {
          console.error(JSON.stringify({ ev: 'turn_mint_failed', status: res.status }));
          server.send(JSON.stringify({ error: 'turn_unavailable' }));
          server.close(1011, 'upstream error');
          return;
        }
        const data = await res.json();
        server.send(JSON.stringify({ iceServers: Array.isArray(data.iceServers) ? data.iceServers : [] }));
        server.close(1000, 'ok');
      } catch (err) {
        console.error(JSON.stringify({ ev: 'turn_mint_err', message: String(err && err.message || err) }));
        try { server.close(1011, 'error'); } catch {}
      }
    })());

    return new Response(null, { status: 101, webSocket: client });
  }
};
