// V34 cache guard: prevent an older PWA/service worker from serving stale auth code.
window.__APP_VERSION__ = '35.0.0';
if ('serviceWorker' in navigator) {
  window.addEventListener('load', async () => {
    try {
      const versionKey='de_app_version';
      const previous=localStorage.getItem(versionKey);
      if(previous !== window.__APP_VERSION__ && !sessionStorage.getItem('de_cache_reset_v35')){
        sessionStorage.setItem('de_cache_reset_v35','1');
        localStorage.setItem(versionKey, window.__APP_VERSION__);
        const regs=await navigator.serviceWorker.getRegistrations();
        await Promise.all(regs.map(r=>r.unregister()));
        if(window.caches){
          const names=await caches.keys();
          await Promise.all(names.map(n=>caches.delete(n)));
        }
        location.reload();
        return;
      }
      localStorage.setItem(versionKey, window.__APP_VERSION__);
      const regs = await navigator.serviceWorker.getRegistrations();
      for (const reg of regs) { await reg.update(); }
    } catch (e) { console.warn('Service worker update check failed', e); }
  });
}
