# Digital Empire Service Center — GitHub Pages

This package is prepared for the GitHub repository `digital-empire-service-center`. The Vite source and existing Firebase integration are retained. GitHub Pages deploys the static frontend; Firebase remains the authentication/data service in this version.

## Deploy
1. Upload the contents of this package to the repository root (not the ZIP file and not an enclosing folder).
2. Ensure the default branch is `main`.
3. Open Settings → Pages and select **GitHub Actions** as the build/deployment source.
4. The included workflow builds with `npm ci` and publishes `dist` on each push to `main`.
5. The expected site URL is `https://digitalempireservicecenter.github.io/digital-empire-service-center/`.

The Vite base path and PWA asset paths are configured for that repository URL. If the repository name changes, update `base` in `vite.config.js`.

## Firebase configuration note
The existing `.env.production` contains Firebase Web SDK configuration used by the browser build. Firebase web config values are public client configuration, not server credentials. Before publishing, restrict the Firebase API key to the required APIs and configure Firebase Authentication authorized domains and Firestore/Storage security rules. Never put service-account JSON, private keys, admin credentials, customer exports, or database backups in this repository.

## Important
GitHub Pages only hosts the frontend. It does not run the Termux backend or host a private database. The existing app continues to use its configured Firebase project until a separate, tested migration is completed.
