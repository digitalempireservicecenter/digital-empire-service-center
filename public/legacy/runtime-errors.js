window.addEventListener('unhandledrejection', e => {
  console.error('Unhandled promise rejection', e.reason);
  const el=document.getElementById('login-error');
  if(el && document.getElementById('login-screen')?.style.display !== 'none'){
    el.textContent='The app could not complete that operation. Please check your connection and try again.';
    el.style.display='block';
  }
});
window.addEventListener('error', e => {
  console.error('Unhandled application error', e.error || e.message);
});
