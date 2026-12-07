# Tunnel Providers Guide

`gemini-win-mcp` listens strictly on `127.0.0.1` (default port `8765`) and relies on an external HTTPS tunnel for on-demand public reachability. Because OAuth 2.1 binds tokens and metadata (`issuer`) to your public origin, **always use a stable hostname** rather than a random ephemeral URL that changes on every restart.

---

## 1. ngrok Free Static Dev Domain (Recommended Default)

Fastest zero-domain setup for personal Windows machines.

### Setup Steps
1. Sign up for an ngrok account and choose **Share Localhost** during onboarding (not Gateway / AI Gateway).
2. Install ngrok `>= 3.x` (older `3.3.x` builds from WinGet may not support `--url`; verify with `ngrok version`).
3. Authenticate your local CLI:
   ```powershell
   ngrok config add-authtoken <YOUR_AUTHTOKEN>
   ```
4. Open the ngrok Dashboard → **Domains**, and copy your assigned static development domain ending in `.ngrok-free.dev`.
   > **Common pitfall**: Copy the **Domain** value (e.g. `<your-dev-domain>.ngrok-free.dev`), **not** the internal Resource ID starting with `rd_`.
5. Configure `config.toml`:
   ```toml
   [server]
   host = "127.0.0.1"
   port = 8765
   public_url = "https://<your-dev-domain>.ngrok-free.dev"
   mcp_path = "/mcp"

   [tunnel]
   provider = "ngrok"
   binary_path = ""
   domain = "<your-dev-domain>.ngrok-free.dev"
   ngrok_disable_inspect = true
   ```

### Security & Usage Notes
- **`--inspect=false`**: Enabled by default via `ngrok_disable_inspect = true` so the local ngrok agent does not expose cleartext HTTP request/response bodies on `127.0.0.1:4040`.
- **First-time browser interstitial**: On your very first OAuth redirect in a browser, ngrok's free tier may show a blue warning screen. Click **Visit Site** once to proceed to the local `gemini-win-mcp` consent page.
- **Free plan limits**: ngrok's free tier enforces monthly bandwidth and request-rate caps. If large recursive searches suddenly hit `429` or disconnect, check your ngrok dashboard quota.

---

## 2. Cloudflare Named Tunnel (`cloudflared`)

Best if you already own a domain managed by Cloudflare DNS and want no free-tier bandwidth surprises.

> **Why Named Tunnel instead of Quick Tunnel?** Cloudflare Quick Tunnels (`trycloudflare.com`) generate a brand-new hostname on every restart, which invalidates OAuth `issuer` URLs and forces re-registering your Web AI connector every session.

### Setup Steps
1. Install `cloudflared` and authenticate:
   ```powershell
   cloudflared tunnel login
   cloudflared tunnel create gemini-win-mcp
   ```
2. Route a DNS record (e.g. `mcp.example.com`) to the tunnel:
   ```powershell
   cloudflared tunnel route dns gemini-win-mcp mcp.example.com
   ```
3. Configure `~/.cloudflared/config.yml` (on Windows: `%USERPROFILE%\.cloudflared\config.yml`), pointing `service` to your local loopback address (`127.0.0.1` port `8765`):
   ```yaml
   tunnel: <YOUR-TUNNEL-UUID>
   credentials-file: C:\Users\<YourUser>\.cloudflared\<YOUR-TUNNEL-UUID>.json

   ingress:
     - hostname: mcp.example.com
       service: http://<LOCAL_HOST>:<LOCAL_PORT>   # e.g. 127.0.0.1 and 8765
     - service: http_status:404
   ```
4. Update `config.toml`:
   ```toml
   [server]
   public_url = "https://mcp.example.com"

   [tunnel]
   provider = "cloudflared"
   domain = "gemini-win-mcp"
   ```
5. The generated launcher runs `cloudflared tunnel run gemini-win-mcp` on demand and disconnects as soon as you close the window.

---

## 3. Tailscale Funnel

Zero-config HTTPS on your `*.ts.net` tailnet hostname if you already use Tailscale.

### Setup Steps
1. Enable **HTTPS Certificates** and **Funnel** in your Tailscale admin console.
2. Update `config.toml`:
   ```toml
   [server]
   public_url = "https://<machine-name>.<tailnet-name>.ts.net"

   [tunnel]
   provider = "tailscale"
   domain = "<machine-name>.<tailnet-name>.ts.net"
   ```
3. Launch on demand (foreground, closes when terminal closes):
   ```powershell
   tailscale funnel 8765
   ```

---

## 4. Manual / Self-Hosted Reverse Proxy

If you terminate TLS with Caddy, Nginx, or FRP on your own VPS:

1. Forward `https://mcp.example.com` to your local `127.0.0.1:8765` listener (ensure HTTP/1.1 streaming and `Authorization` headers are passed through intact).
2. Set in `config.toml`:
   ```toml
   [server]
   public_url = "https://mcp.example.com"

   [tunnel]
   provider = "manual"
   ```
3. Start only the local server when needed:
   ```powershell
   uv run --no-sync gemini-win-mcp serve
   ```
