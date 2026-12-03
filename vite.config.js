import { defineConfig } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';
import { fileURLToPath, URL } from 'node:url';

const r = (p) => fileURLToPath(new URL(p, import.meta.url));

const base = '/digital-empire-service-center/';

export default defineConfig({
  base,
  appType: 'spa',
  build: {
    target: 'es2022',
    sourcemap: false,
    cssCodeSplit: true,
    reportCompressedSize: true,
    chunkSizeWarningLimit: 500,
    rolldownOptions: {
      // IMPORTANT: without this, Vite only builds index.html.
      // catch-all rewrite ("**" -> "/index.html") ends up serving
      input: {
        main: r('index.html'),
        receiptVerify: r('receipt-verify.html'),
      },
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'firebase-core',
              test: /node_modules[\\/]firebase[\\/]app/,
              priority: 30,
              minSize: 20000,
            },
            {
              name: 'firebase-auth',
              test: /node_modules[\\/]firebase[\\/]auth/,
              priority: 25,
              minSize: 20000,
            },
            {
              name: 'zod',
              test: /node_modules[\\/]zod[\\/]/,
              priority: 20,
              minSize: 10000,
            },
            {
              name: 'vendor',
              test: /node_modules[\\/]/,
              priority: 10,
              minSize: 20000,
            },
          ],
        },
        chunkFileNames: 'assets/chunks/[name]-[hash].js',
      },
    },
  },
  server: {
    host: true,
    headers: { 'Content-Security-Policy': "default-src 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/ https://www.recaptcha.net/; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' ws: wss: https://*.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://firebaseappcheck.googleapis.com https://recaptchaenterprise.googleapis.com https://www.google.com/recaptcha/ https://www.recaptcha.net/ https://cloudflareinsights.com; frame-src https://www.google.com/recaptcha/ https://www.recaptcha.net/; worker-src 'self' blob:" },
    // Allow only domains controlled by this project.
    // For temporary Cloudflare Quick Tunnels, use
    // __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS instead of enabling all hosts.
    allowedHosts: ['servernkr.online', '.servernkr.online'],
    hmr: { protocol: 'wss', host: 'servernkr.online', clientPort: 443 },
  },
  preview: {
    host: true,
    headers: { 'Content-Security-Policy': "default-src 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/ https://www.recaptcha.net/; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' ws: wss: https://*.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://firebaseappcheck.googleapis.com https://recaptchaenterprise.googleapis.com https://www.google.com/recaptcha/ https://www.recaptcha.net/ https://cloudflareinsights.com; frame-src https://www.google.com/recaptcha/ https://www.recaptcha.net/; worker-src 'self' blob:" },
    allowedHosts: ['servernkr.online', '.servernkr.online'],
  },
  plugins: [
    VitePWA({
      registerType: 'autoUpdate',
      injectRegister: 'auto',
      includeAssets: ['favicon.svg', 'logo.webp'],
      manifest: {
        name: 'Digital Empire Service Center',
        short_name: 'Digital Empire',
        description: 'Digital service center customer, service and receipt management.',
        start_url: base,
        scope: base,
        display: 'standalone',
        background_color: '#212121',
        theme_color: '#10a37f',
        icons: [
          { src: `${base}pwa-192.png`, sizes: '192x192', type: 'image/png' },
          { src: `${base}pwa-512.png`, sizes: '512x512', type: 'image/png' },
        ],
      },
      workbox: {
        navigateFallback: `${base}index.html`,
        navigateFallbackDenylist: [/^\/receipt-verify\.html(?:$|\?)/],
        globPatterns: ['**/*.{js,css,html,svg,webp,woff2}'],
        cleanupOutdatedCaches: true,
      },
    }),
  ],
});
