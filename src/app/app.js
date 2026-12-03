import '../auth/firebase-bridge.js';


/* Business logo (embedded) */
const LOGO_SRC = `${import.meta.env.BASE_URL}logo.webp`;

/* =========================================================
   STORAGE HELPERS
========================================================= */
const KEY = {
  AUTH:'de_auth', PROFILE:'de_user_profile', CUSTOMERS:'de_customers', SERVICES:'de_services',
  RECEIPT_SEQ:'de_receipt_seq', RECEIPT_MAP:'de_receipt_identity_map', BIZ:'de_biz_details', LANG:'de_lang',
  CUSTOMER_SEQ:'de_customer_seq', SERVICE_SEQ:'de_service_seq', THEME:'de_theme',
  DASH_WIDGETS:'de_dashboard_widgets',
  CLOUD_CONFIG:'de_cloud_config'
};

/* =========================================================
   STORAGE ENGINE — IndexedDB (with legacy localStorage fallback)
   ARCHITECTURE: localStorage is synchronous (blocks the main thread on
   every read/write), capped at ~5-10MB, and stores everything as one big
   string per key — all of which gets worse as customers/services grow
   (receipts, photos, ID documents as base64 add up fast). IndexedDB is
   asynchronous, has a much larger practical quota (typically hundreds of
   MB, browser-dependent), and scales to a lot more records without
   freezing the UI. sget/sset keep the exact same signature as before, so
   every call site in this file (~30 of them) needed zero changes.
   A one-time migration copies any existing localStorage data into
   IndexedDB the first time a returning user opens this upgraded version,
   so nothing is lost.
========================================================= */
const IDB_NAME = 'DESC_DB';
const IDB_VERSION = 3;
const IDB_STORE = 'kv';
const SECURE_KEY_ID = '__secure_storage_key_v1';
let _idbPromise = null;
let _secureKeyPromise = null;
function idbOpen(){
  if(_idbPromise) return _idbPromise;
  _idbPromise = new Promise((resolve, reject)=>{
    if(!('indexedDB' in window)){ reject(new Error('IndexedDB is not supported in this browser')); return; }
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = ()=>{ const db=req.result; if(!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE,{keyPath:'key'}); };
    req.onsuccess=()=>resolve(req.result); req.onerror=()=>reject(req.error);
    req.onblocked=()=>reject(new Error('IndexedDB upgrade is blocked by another open tab. Close other app tabs and retry.'));
  });
  return _idbPromise;
}
function idbGet(key){ return idbOpen().then(db=>new Promise((resolve,reject)=>{ const tx=db.transaction(IDB_STORE,'readonly'); const req=tx.objectStore(IDB_STORE).get(key); req.onsuccess=()=>resolve(req.result?req.result.value:undefined); req.onerror=()=>reject(req.error); })); }
function idbSet(key,value){ return idbOpen().then(db=>new Promise((resolve,reject)=>{ const tx=db.transaction(IDB_STORE,'readwrite'); tx.objectStore(IDB_STORE).put({key,value}); tx.oncomplete=()=>resolve(); tx.onerror=()=>reject(tx.error); })); }
function idbDelete(key){ return idbOpen().then(db=>new Promise((resolve,reject)=>{ const tx=db.transaction(IDB_STORE,'readwrite'); tx.objectStore(IDB_STORE).delete(key); tx.oncomplete=()=>resolve(); tx.onerror=()=>reject(tx.error); })); }
const SENSITIVE_KEYS = new Set([KEY.CUSTOMERS, KEY.SERVICES]);
// User-scoped local storage: customer/service/business data must never be
// shared between Firebase accounts on the same browser/device.
const USER_SCOPED_KEYS = new Set([
  KEY.CUSTOMERS, KEY.SERVICES, KEY.RECEIPT_SEQ, KEY.RECEIPT_MAP, KEY.BIZ, KEY.PROFILE, KEY.CUSTOMER_SEQ, KEY.SERVICE_SEQ
]);
let _storageUid = null;
function setStorageUser(uid){ _storageUid = uid || null; }
function storageKey(k){
  return USER_SCOPED_KEYS.has(k) && _storageUid ? `${k}:uid:${_storageUid}` : k;
}
function secureCryptoAvailable(){ return !!(window.isSecureContext && window.crypto && window.crypto.subtle); }
async function getSecureStorageKey(){
  if(_secureKeyPromise) return _secureKeyPromise;
  _secureKeyPromise=(async()=>{
    if(!secureCryptoAvailable()) throw new Error('Secure local storage requires HTTPS or localhost.');
    const existing=await idbGet(SECURE_KEY_ID);
    if(existing && existing.cryptoKey) return existing.cryptoKey;
    const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    await idbSet(SECURE_KEY_ID,{version:1,cryptoKey:key}); return key;
  })().catch(e=>{_secureKeyPromise=null;throw e;});
  return _secureKeyPromise;
}
async function secureEncode(value){
  const key=await getSecureStorageKey(), iv=crypto.getRandomValues(new Uint8Array(12));
  const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(value)));
  return {__encrypted:1,version:1,iv:Array.from(iv),data:Array.from(new Uint8Array(cipher))};
}
async function secureDecode(wrapper){
  if(!wrapper || wrapper.__encrypted!==1) return wrapper;
  const key=await getSecureStorageKey(), iv=new Uint8Array(wrapper.iv||[]), data=new Uint8Array(wrapper.data||[]);
  if(iv.length!==12 || !data.length) throw new Error('Encrypted local record is invalid.');
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,data); return JSON.parse(new TextDecoder().decode(plain));
}
let _idbMigrated=false;
async function migrateLocalStorageToIDB(){
  if(_idbMigrated) return;
  const FLAG='de_idb_migrated_v3';
  try{
    const already=await idbGet(FLAG);
    if(!already){
      for(const k of Object.values(KEY)){
        // User-scoped records cannot be migrated under a global key: doing so
        // would make one account's local data visible to another account.
        if(USER_SCOPED_KEYS.has(k)) continue;
        const raw=localStorage.getItem(k);
        if(raw!==null){ try{ await idbSet(k,JSON.parse(raw)); localStorage.removeItem(k); }catch(e){ console.warn('Skipped migrating malformed key',k,e); } }
      }
      await idbSet(FLAG,true);
    }
    for(const k of SENSITIVE_KEYS){ const raw=await idbGet(k); if(raw!==undefined && !(raw && raw.__encrypted===1)) await idbSet(k,await secureEncode(raw)); }
  }catch(e){ console.warn('Secure local storage migration deferred:', e.message || e); }
  _idbMigrated=true;
}
async function sget(k,fallback){
  try{
    await migrateLocalStorageToIDB();
    if(SENSITIVE_KEYS.has(k) && !secureCryptoAvailable()) return fallback;
    const sk=storageKey(k);
    const v=await idbGet(sk);
    if(v!==undefined) return SENSITIVE_KEYS.has(k)?await secureDecode(v):v;
    if(SENSITIVE_KEYS.has(k)) return fallback;
    const raw=localStorage.getItem(sk); return raw!==null?JSON.parse(raw):fallback;
  }catch(e){
    if(SENSITIVE_KEYS.has(k)){
      console.warn('Sensitive local storage unavailable:', e.message || e);
      return fallback;
    }
    console.warn('Storage read fallback:', e.message || e);
    try{ const sk=storageKey(k); const raw=localStorage.getItem(sk); return raw!==null?JSON.parse(raw):fallback; }catch(_){ return fallback; }
  }
}
async function sset(k,v){
  if(SENSITIVE_KEYS.has(k) && !secureCryptoAvailable()){
    showToast('HTTPS is required to securely save customer/service data.','err');
    return false;
  }
  try{
    const sk=storageKey(k);
    await idbSet(sk,SENSITIVE_KEYS.has(k)?await secureEncode(v):v);
    if(SENSITIVE_KEYS.has(k)){try{localStorage.removeItem(sk);}catch(_){} }
    if(window.CloudSync) window.CloudSync.notifyLocalChange(k,v);
    return true;
  }catch(e){
    if(SENSITIVE_KEYS.has(k)){
      console.warn('Secure storage write blocked:', e.message || e);
      showToast('Secure storage is unavailable. Use HTTPS or localhost.','err');
      return false;
    }
    console.warn('Storage write fallback:', e.message || e);
    try{ localStorage.setItem(sk,JSON.stringify(v)); if(window.CloudSync) window.CloudSync.notifyLocalChange(k,v); return true; }
    catch(e2){ showToast('Could not save — browser storage is full or unavailable','err'); return false; }
  }
}

let CUSTOMERS = [];
let SERVICES = [];
let BIZ = { name:'Digital Empire Service Center', address:'Main Market Road, Azamgarh, Uttar Pradesh', mobile:'+91 90000 00000', gstin:'', upiId:'', signature:'', stamp:'' };
let RECEIPT_SEQ = 0;
let CUSTOMER_SEQ = 0;
let SERVICE_SEQ = 0;
let LANG = 'en';
let currentReceiptService = null;
let THEME = 'light';
let USER_PROFILE = { name:'', mobile:'', address:'' };
let DASH_WIDGETS = {quick:true,action:true,recent:true,topServices:true,insights:true,followups:true,feedback:true,messages:true};

/* Fast O(1) lookup indexes — avoids re-scanning the whole CUSTOMERS/SERVICES
   array on every table row while rendering (was O(n×m) before). Rebuilt
   whenever the underlying arrays change. */
let CUST_INDEX = new Map();
let SVC_INDEX = new Map();
function rebuildIndexes(){
  CUST_INDEX = new Map(CUSTOMERS.map(c=>[c.id,c]));
  SVC_INDEX = new Map(SERVICES.map(s=>[s.id,s]));
}
function getCustomer(id){ return CUST_INDEX.get(id); }
function getService(id){ return SVC_INDEX.get(id); }

/* =========================================================
   AUTH — Firebase Authentication only
   SECURITY: application passwords are never stored locally. The app uses
   Firebase Auth as the authoritative identity provider.
========================================================= */
const APP_CHECK_SITE_KEY = window.__APP_CHECK_SITE_KEY || '';
// Firebase config is declared synchronously here as a production-safe fallback.
// The npm/Vite bridge also publishes the same config asynchronously, but the
// login boot sequence must never depend on module evaluation timing.
const FIREBASE_AUTH_CONFIG = Object.assign({
  apiKey: 'AIzaSyDpFC_CFAVpDQsiWny8NUKzdCQMPhPA2cw',
  authDomain: 'digital-empire-service-c-ddcbb.firebaseapp.com',
  projectId: 'digital-empire-service-c-ddcbb',
  storageBucket: 'digital-empire-service-c-ddcbb.firebasestorage.app',
  messagingSenderId: '201622908398',
  appId: '1:201622908398:web:3ff04213982dca78ab670b'
}, window.__FIREBASE_CONFIG || {});
let _authReady = false;
let _authUser = null;
let _authInitPromise = null;

async function initAuth(){
  if(_authInitPromise) return _authInitPromise;
  _authInitPromise = (async()=>{
    try{
      if(!FIREBASE_AUTH_CONFIG || !FIREBASE_AUTH_CONFIG.apiKey || !FIREBASE_AUTH_CONFIG.projectId || !FIREBASE_AUTH_CONFIG.authDomain || !FIREBASE_AUTH_CONFIG.appId){
        throw new Error('Firebase configuration is incomplete');
      }
      await fbConnectWithConfig(FIREBASE_AUTH_CONFIG);
      _authReady = true;
      if(_fb && _fb.auth && _fb.auth.currentUser){
        _authUser = _fb.auth.currentUser;
        await boot();
      }
      return _authUser;
    }catch(e){
      console.error('Firebase Auth initialization failed', e);
      _authReady = false;
      const errEl = document.getElementById('login-error');
      if(errEl){
        const code=String(e&&e.code||'');
        errEl.textContent = code ? `Firebase initialization failed (${code}).` : 'Firebase authentication could not be initialized. Check your internet connection, Firebase configuration and authorized domain.';
        errEl.style.display = 'block';
      }
      // Do not permanently cache a failed initialization. A transient
      // desktop network/module failure must be recoverable on the next login.
      _authInitPromise = null;
      return null;
    }
  })();
  return _authInitPromise;
}

let _loginFails = 0;
let _loginLockUntil = 0;
function loginLockRemainingMs(){ return Math.max(0, _loginLockUntil - Date.now()); }

function firebaseAuthDiagnostics(){
  const cfg=FIREBASE_AUTH_CONFIG || window.__FIREBASE_CONFIG || {};
  return {
    projectId: cfg.projectId || '(missing)',
    authDomain: cfg.authDomain || '(missing)',
    appId: cfg.appId || '(missing)',
    host: location.host,
    protocol: location.protocol,
    secureContext: window.isSecureContext === true,
    authReady: !!_authReady,
    currentUser: !!(_fb && _fb.auth && _fb.auth.currentUser)
  };
}
window.__firebaseAuthDiagnostics = firebaseAuthDiagnostics;

async function handleLogin(){
  const errEl = document.getElementById('login-error');
  const remaining = loginLockRemainingMs();
  if(remaining > 0){
    errEl.textContent = `Too many attempts. Try again in ${Math.ceil(remaining/1000)}s.`;
    errEl.style.display = 'block';
    return;
  }
  const email = document.getElementById('login-user').value.trim().toLowerCase();
  const password = document.getElementById('login-pass').value;
  if(!email || !password){
    errEl.textContent = 'Enter your Firebase email and password.';
    errEl.style.display = 'block';
    return;
  }
  const btn = document.querySelector('#login-screen .btn-primary');
  try{
    errEl.style.display = 'none';
    if(btn){ btn.disabled=true; btn.textContent='Signing in…'; }
    await initAuth();
    if(!_authReady || !_fb || !_fb.auth) throw new Error('Firebase Authentication is not ready');
    const loginCredential = await _fb.mod.signInWithEmailAndPassword(_fb.auth, email, password);
    if(!loginCredential.user.emailVerified){
      try{ await _fb.mod.sendEmailVerification(loginCredential.user); }catch(verificationError){ console.warn('Verification email resend skipped:', verificationError); }
      await _fb.mod.signOut(_fb.auth);
      errEl.textContent='Email not verified. We sent a verification email. Verify your email first, then sign in again.';
      errEl.style.display='block';
      return;
    }
    _loginFails = 0;
    document.getElementById('login-pass').value = '';
  }catch(e){
    console.error('Firebase login failed', e);
    _loginFails += 1;
    if(_loginFails >= 5) _loginLockUntil = Date.now() + Math.min(30000, 2000 * Math.pow(2, _loginFails - 5));
    const code = String(e && e.code || '');
    const messages = {
      'auth/invalid-credential':'Email/password was rejected by Firebase. If the password was recently reset, use the new password and make sure this app is connected to the same Firebase project.',
      'auth/invalid-login-credentials':'Email/password was rejected by Firebase. Check the account in Firebase Authentication → Users.',
      'auth/user-not-found':'No Firebase Authentication user exists for this email address.',
      'auth/wrong-password':'The Firebase password is incorrect.',
      'auth/too-many-requests':'Firebase temporarily blocked sign-in attempts. Wait a few minutes before trying again.',
      'auth/network-request-failed':'Firebase could not be reached. Check internet, DNS, firewall and HTTPS.',
      'auth/operation-not-allowed':'Email/Password sign-in is disabled in Firebase Authentication.',
      'auth/invalid-api-key':'The Firebase API key is invalid or belongs to a different project.',
      'auth/app-not-authorized':'This domain is not authorized in Firebase Authentication.',
      'auth/unauthorized-domain':`This domain (${location.hostname}) is not authorized in Firebase Authentication. Add it under Firebase Console → Authentication → Settings → Authorized domains.`,
      'auth/configuration-not-found':'Firebase Authentication is not configured for this project.',
      'auth/invalid-email':'The email address format is invalid.'
    };
    errEl.textContent = messages[code] || `Firebase login failed${code ? ` (${code})` : ''}. Open F12 → Console for the complete error.`;
    errEl.style.display = 'block';
  } finally {
    if(btn){ btn.disabled=false; btn.textContent='Sign in'; }
  }
}

async function handleSignup(){
  const errEl=document.getElementById('login-error');
  const email=(document.getElementById('signup-user')?.value||'').trim().toLowerCase();
  const password=document.getElementById('signup-pass')?.value||'';
  const confirm=document.getElementById('signup-pass-confirm')?.value||'';

  // Strict client-side email validation: reject emoji/whitespace and malformed domains.
  const emailPattern=/^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$/i;
  if(!email || !password || !confirm){
    errEl.textContent='Enter email, password and password confirmation.';
    errEl.style.display='block'; return;
  }
  if(!emailPattern.test(email) || /[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\s]/u.test(email)){
    errEl.textContent='Enter a valid email address, for example name@gmail.com.';
    errEl.style.display='block'; return;
  }
  if(password.length < 8){
    errEl.textContent='Password must be at least 8 characters.';
    errEl.style.display='block'; return;
  }
  if(password !== confirm){
    errEl.textContent='Passwords do not match.';
    errEl.style.display='block'; return;
  }

  const btn=document.getElementById('signup-btn');
  try{
    errEl.style.display='none';
    if(btn){btn.disabled=true;btn.textContent='Creating account…';}
    await initAuth();
    if(!_authReady || !_fb || !_fb.auth) throw new Error('Firebase Authentication is not ready');

    const credential=await _fb.mod.createUserWithEmailAndPassword(_fb.auth,email,password);
    const createdUser=credential.user;

    // IMPORTANT: do not provision business data and do not keep the session signed in
    // until the user has verified ownership of the email address.
    await _fb.mod.sendEmailVerification(createdUser);

    // Sign out immediately. The account exists in Firebase as unverified, but cannot
    // enter the application or create its business root until emailVerified is true.
    await _fb.mod.signOut(_fb.auth);

    document.getElementById('login-user').value=email;
    document.getElementById('login-pass').value='';
    if(document.getElementById('signup-user')) document.getElementById('signup-user').value='';
    if(document.getElementById('signup-pass')) document.getElementById('signup-pass').value='';
    if(document.getElementById('signup-pass-confirm')) document.getElementById('signup-pass-confirm').value='';

    showLoginMode('signin');
    errEl.textContent='Verification email sent. Open your email, verify your address, then sign in.';
    errEl.style.display='block';
  }catch(e){
    console.error('Firebase signup failed',e);
    const code=String(e&&e.code||'');
    const messages={
      'auth/email-already-in-use':'An account with this email already exists. If it is yours, verify it and sign in.',
      'auth/invalid-email':'The email address format is invalid.',
      'auth/weak-password':'Choose a stronger password (at least 8 characters).',
      'auth/operation-not-allowed':'Email/Password sign-up is disabled in Firebase Authentication.',
      'auth/network-request-failed':'Firebase could not be reached. Check your internet connection.',
      'auth/unauthorized-domain':`This domain (${location.hostname}) is not authorized in Firebase Authentication.`,
      'auth/missing-email':'Enter your email address.',
      'auth/too-many-requests':'Too many requests. Please wait a few minutes and try again.'
    };
    errEl.textContent=messages[code] || `Account creation failed${code ? ` (${code})` : ''}.`;
    errEl.style.display='block';
  }finally{
    if(btn){btn.disabled=false;btn.textContent='Create account';}
  }
}

function showLoginMode(mode){
  const signIn=document.getElementById('signin-form'); const signUp=document.getElementById('signup-form');
  if(!signIn||!signUp) return;
  const isSignup=mode==='signup'; signIn.style.display=isSignup?'none':'block'; signUp.style.display=isSignup?'block':'none';
  const err=document.getElementById('login-error'); if(err) err.style.display='none';
}

async function sendLoginReset(){
  const errEl=document.getElementById('login-error');
  const email=document.getElementById('login-user').value.trim().toLowerCase();
  if(!email){ errEl.textContent='Enter your Firebase email first, then click Forgot password.'; errEl.style.display='block'; return; }
  try{
    await initAuth();
    if(!_authReady || !_fb || !_fb.auth) throw new Error('Firebase Authentication is not ready');
    await _fb.mod.sendPasswordResetEmail(_fb.auth,email);
    errEl.textContent='Password reset email sent. Check your inbox and spam folder.';
    errEl.style.display='block';
  }catch(e){
    console.error('Password reset failed',e);
    const code=String(e&&e.code||'');
    const messages={
      'auth/unauthorized-domain':`This domain (${location.hostname}) is not authorized in Firebase Authentication.`,
      'auth/user-not-found':'No Firebase Authentication user exists for this email address.',
      'auth/invalid-email':'The email address format is invalid.',
      'auth/network-request-failed':'Firebase could not be reached. Check your internet connection.'
    };
    errEl.textContent=messages[code]||`Password reset failed${code?` (${code})`:''}.`;
    errEl.style.display='block';
  }
}

async function logout(){
  // Close any portal modal/overlay first so the profile modal cannot remain visible after sign-out.
  try{ closeModal('user-profile-modal'); }catch(e){}
  try{ if(_fb && _fb.auth) await _fb.mod.signOut(_fb.auth); }catch(e){ console.error(e); }
  _authUser = null;
  const appEl=document.getElementById('app');
  const loginEl=document.getElementById('login-screen');
  if(appEl){
    appEl.classList.remove('app-visible');
    appEl.style.setProperty('display','none','important');
    delete appEl.dataset.booted;
  }
  if(loginEl){
    loginEl.classList.remove('app-hidden');
    loginEl.style.setProperty('display','flex','important');
  }
  document.getElementById('login-pass').value='';
}

async function changePassword(){
  const oldP = document.getElementById('cp-old').value;
  const newP = document.getElementById('cp-new').value;
  const conf = document.getElementById('cp-confirm').value;
  const user = _fb && _fb.auth ? _fb.auth.currentUser : null;
  if(!user || !user.email){ showToast('You are not signed in', 'err'); return; }
  if(!oldP || !newP){ showToast('Enter the current and new password', 'err'); return; }
  if(newP.length < 6){ showToast('New password must be at least 6 characters', 'err'); return; }
  if(newP !== conf){ showToast('New password and confirmation do not match', 'err'); return; }
  try{
    const credential = _fb.mod.EmailAuthProvider.credential(user.email, oldP);
    await _fb.mod.reauthenticateWithCredential(user, credential);
    await _fb.mod.updatePassword(user, newP);
    document.getElementById('cp-old').value='';
    document.getElementById('cp-new').value='';
    document.getElementById('cp-confirm').value='';
    showToast('Firebase password updated', 'ok');
  }catch(e){
    console.error('Password update failed', e);
    showToast(e && e.code==='auth/wrong-password' ? 'Current password is incorrect' : 'Could not update password', 'err');
  }
}

/* =========================================================
   NAV
========================================================= */
const ICONS = {
  dashboard:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  customers:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
  services:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M9 13h6"/><path d="M9 17h6"/></svg>',
  reports:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><rect x="7" y="12" width="3" height="6" rx="0.5"/><rect x="13" y="8" width="3" height="10" rx="0.5"/><rect x="19" y="5" width="0" height="13"/><rect x="18" y="5" width="3" height="13" rx="0.5"/></svg>',
  notifications:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
  settings:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.63.85 1.09 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
  bell:'<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
  menu:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>',
  plus:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  users:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>',
  cash:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="2"/><circle cx="12" cy="12" r="3"/><path d="M6 12h.01M18 12h.01"/></svg>',
  clock:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>',
  check:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
  trend:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/></svg>',
};
const NAV_ITEMS = [
  {id:'dashboard', label:{en:'Dashboard',hi:'डैशबोर्ड'}, icon:ICONS.dashboard},
  {id:'customers', label:{en:'Customers',hi:'ग्राहक'}, icon:ICONS.customers},
  {id:'services', label:{en:'Services',hi:'सेवाएं'}, icon:ICONS.services},
  {id:'reports', label:{en:'Reports',hi:'रिपोर्ट'}, icon:ICONS.reports},
  {id:'notifications', label:{en:'Notifications',hi:'सूचनाएं'}, icon:ICONS.notifications},
];
function renderNav(){
  const c = document.getElementById('nav-group');
  c.innerHTML = NAV_ITEMS.map(n => `
    <div class="nav-item ${n.id==='dashboard'?'active':''}" data-nav="${n.id}" onclick="showPage('${n.id}')">
      <span class="nav-ic">${n.icon}</span><span>${n.label[LANG]}</span>
    </div>`).join('');
}
function showPage(id){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.querySelector(`.page[data-page="${id}"]`).classList.add('active');
  document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
  const navEl = document.querySelector(`.nav-item[data-nav="${id}"]`);
  if(navEl) navEl.classList.add('active');
  const item = NAV_ITEMS.find(n=>n.id===id);
  document.getElementById('page-title').textContent = item ? item.label[LANG] : id;
  document.getElementById('sidebar').classList.remove('open');
  if(id==='dashboard') renderDashboard();
  if(id==='customers') renderCustomers();
  if(id==='services') renderServices();
  if(id==='reports') renderReports();
  if(id==='notifications') renderNotifications();
  if(id==='settings') loadSettingsForm();
}
const PORTAL_THEMES = ['light','dark','ocean','purple','slate','emerald'];
function applyTheme(t){
  if(!PORTAL_THEMES.includes(t)) t='light';
  THEME=t;
  document.documentElement.setAttribute('data-theme',t);
  const btn=document.getElementById('theme-toggle-btn');
  if(btn) btn.title=`Theme: ${t.charAt(0).toUpperCase()+t.slice(1)}`;
}
function toggleTheme(){
  const i=PORTAL_THEMES.indexOf(THEME);
  applyTheme(PORTAL_THEMES[(i+1)%PORTAL_THEMES.length]);
  sset(KEY.THEME,THEME);
}
/* =========================================================
   COMMAND PALETTE (smart quick search across customers & services)
========================================================= */
let cmdkActiveIdx = -1;
function openCommandPalette(){
  openModalEl('cmdk-modal');
  const input = document.getElementById('cmdk-input');
  input.value = '';
  cmdkActiveIdx = -1;
  renderCmdkResults();
  setTimeout(()=>input.focus(), 30);
}
// SMART: score matches instead of returning them in raw array order, so an
// exact/prefix match on the most important field (ID, mobile, name) always
// surfaces above a coincidental substring match buried in a lesser field.
function matchScore(fields, q){
  let best = -1;
  for(const raw of fields){
    const f = (raw||'').toLowerCase();
    if(!f) continue;
    if(f === q) best = Math.max(best, 100);
    else if(f.startsWith(q)) best = Math.max(best, 75);
    else if(f.includes(q)) best = Math.max(best, 50);
  }
  return best;
}
function cmdkResultList(){
  const q = (document.getElementById('cmdk-input').value||'').toLowerCase().trim();
  if(!q) return [];
  const results = [];
  CUSTOMERS.forEach(c=>{
    const score = matchScore([c.id,c.name,c.mobile,c.aadhaar,c.pan], q);
    if(score >= 0) results.push({type:'customer', id:c.id, title:c.name, sub:`${c.id} · ${c.mobile||'—'}`, score});
  });
  SERVICES.forEach(s=>{
    const cust = getCustomer(s.customerId);
    const itemFields = serviceItems(s).flatMap(it=>[it.category, it.name, it.appno]);
    const score = matchScore([s.id, s.receiptNo, cust?cust.name:'', ...itemFields], q);
    if(score >= 0) results.push({type:'service', id:s.id, title:serviceLabel(s), sub:`${cust?cust.name:'—'} · ${s.id} · ${fmtMoney(s.amount)}`, score});
  });
  results.sort((a,b)=> b.score - a.score);
  return results.slice(0,25);
}
function renderCmdkResults(){
  cmdkActiveIdx = -1;
  const results = cmdkResultList();
  const q = (document.getElementById('cmdk-input').value||'').trim();
  const box = document.getElementById('cmdk-results');
  if(!q){ box.innerHTML = `<div class="cmdk-hint">Type to search customers, services, receipts…</div>`; return; }
  box.innerHTML = results.length ? results.map((r,i)=>`
    <div class="cmdk-row" data-idx="${i}" onclick="cmdkGo('${r.type}','${r.id}')">
      <div class="cmdk-ic">${r.type==='customer'?'👤':'🧾'}</div>
      <div class="cmdk-main">
        <div class="cmdk-title">${esc(r.title)}</div>
        <div class="cmdk-sub">${esc(r.sub)}</div>
      </div>
    </div>`).join('') : `<div class="cmdk-empty">No matches for “${esc(q)}”.</div>`;
}
function cmdkGo(type, id){
  closeModal('cmdk-modal');
  if(type==='customer'){ showPage('customers'); setTimeout(()=>viewCustomer(id), 50); }
  else { showPage('services'); setTimeout(()=>openReceipt(id), 50); }
}
function cmdkKeydown(e){
  const rows = Array.from(document.querySelectorAll('#cmdk-results .cmdk-row'));
  if(e.key==='ArrowDown'){ e.preventDefault(); cmdkActiveIdx = Math.min(cmdkActiveIdx+1, rows.length-1); }
  else if(e.key==='ArrowUp'){ e.preventDefault(); cmdkActiveIdx = Math.max(cmdkActiveIdx-1, 0); }
  else if(e.key==='Enter'){ e.preventDefault(); if(rows[cmdkActiveIdx]) rows[cmdkActiveIdx].click(); else if(rows[0]) rows[0].click(); return; }
  else if(e.key==='Escape'){ closeModal('cmdk-modal'); return; }
  else return;
  rows.forEach(r=>r.classList.remove('active'));
  if(rows[cmdkActiveIdx]){ rows[cmdkActiveIdx].classList.add('active'); rows[cmdkActiveIdx].scrollIntoView({block:'nearest'}); }
}
document.addEventListener('keydown', (e)=>{
  if((e.ctrlKey||e.metaKey) && e.key.toLowerCase()==='k'){
    if(document.getElementById('app').style.display!=='none'){ e.preventDefault(); openCommandPalette(); }
  }
});

function setLang(l){
  LANG = l;
  document.getElementById('lang-en').classList.toggle('active', l==='en');
  document.getElementById('lang-hi').classList.toggle('active', l==='hi');
  sset(KEY.LANG, l);
  renderNav();
  updateProfileChip();
  const active = document.querySelector('.page.active');
  if(active) showPage(active.dataset.page);
}

/* =========================================================
   BOOT
========================================================= */

function setLoginViewportLock(active){
  const root=document.documentElement;
  const body=document.body;
  if(root) root.classList.toggle('login-active', !!active);
  if(body) body.classList.toggle('login-active', !!active);
}

async function boot(){
  const uid = _authUser && _authUser.uid;
  if(!uid) throw new Error('Cannot boot application without an authenticated Firebase user');
  setStorageUser(uid);
  const loginEl=document.getElementById('login-screen');
  const appEl=document.getElementById('app');
  if(loginEl){
    loginEl.classList.add('app-hidden');
    loginEl.style.setProperty('display','none','important');
  }
  if(appEl){
    appEl.classList.add('app-visible');
    appEl.style.setProperty('display','flex','important');
    appEl.dataset.booted='1';
  }
  setLoginViewportLock(false);
  CUSTOMERS = await sget(KEY.CUSTOMERS, []);
  SERVICES = await sget(KEY.SERVICES, []);
  window.__DE_APP_STATE = window.__DE_APP_STATE || {};
  window.__DE_APP_STATE.customers = CUSTOMERS;
  window.__DE_APP_STATE.services = SERVICES;
  await migrateServices();
  BIZ = await sget(KEY.BIZ, BIZ);
  USER_PROFILE = await sget(KEY.PROFILE, USER_PROFILE);
  DASH_WIDGETS = Object.assign(DASH_WIDGETS, await sget(KEY.DASH_WIDGETS, DASH_WIDGETS));
  RECEIPT_SEQ = await sget(KEY.RECEIPT_SEQ, 0);
  // BUGFIX: IDs used to be generated from array.length, so deleting any
  // customer/service and adding a new one produced a DUPLICATE id (e.g. two
  // records both named DESC-CUST-0003), silently corrupting edit/lookup.
  // We now keep a persistent, ever-increasing counter instead. On first run
  // after upgrading, seed the counter from the highest existing numeric ID
  // suffix so old data keeps working.
  CUSTOMER_SEQ = await sget(KEY.CUSTOMER_SEQ, null);
  if(CUSTOMER_SEQ===null){
    CUSTOMER_SEQ = CUSTOMERS.reduce((mx,c)=>{ const n=parseInt(String(c.id||'').split('-').pop(),10); return isNaN(n)?mx:Math.max(mx,n); },0);
    await sset(KEY.CUSTOMER_SEQ, CUSTOMER_SEQ);
  }
  SERVICE_SEQ = await sget(KEY.SERVICE_SEQ, null);
  if(SERVICE_SEQ===null){
    SERVICE_SEQ = SERVICES.reduce((mx,s)=>{ const n=parseInt(String(s.id||'').split('-').pop(),10); return isNaN(n)?mx:Math.max(mx,n); },0);
    await sset(KEY.SERVICE_SEQ, SERVICE_SEQ);
  }
  LANG = await sget(KEY.LANG, 'en');
  document.getElementById('lang-en').classList.toggle('active', LANG==='en');
  document.getElementById('lang-hi').classList.toggle('active', LANG==='hi');
  THEME = await sget(KEY.THEME, 'light');
  applyTheme(THEME);
  rebuildIndexes();
  renderNav();
  const sidebar=document.getElementById('sidebar');
  const backdrop=document.getElementById('sidebar-backdrop');
  if(sidebar) sidebar.classList.remove('open');
  if(backdrop) backdrop.classList.remove('show');
  showPage('dashboard');
  updateNotifBadge();
}
window.addEventListener('DOMContentLoaded', async ()=>{
  const loginLogoEl = document.getElementById('login-logo'); if(loginLogoEl) loginLogoEl.src = LOGO_SRC;
  const sidebarLogoEl = document.getElementById('sidebar-logo'); if(sidebarLogoEl) sidebarLogoEl.src = LOGO_SRC;
  await initAuth();
  document.getElementById('cf-regdate').value = todayStr();
  document.getElementById('sf-date').value = todayStr();
});

// Sidebar is state-driven: only the hamburger opens it. Resize/keyboard
// navigation can close it, preventing delayed/accidental slide-in on mobile.
window.addEventListener('keydown', e=>{
  if(e.key==='Escape'){
    const sidebar=document.getElementById('sidebar');
    const backdrop=document.getElementById('sidebar-backdrop');
    if(sidebar) sidebar.classList.remove('open');
    if(backdrop) backdrop.classList.remove('show');
  }
});
window.addEventListener('resize', ()=>{
  if(window.innerWidth>900){
    const sidebar=document.getElementById('sidebar');
    const backdrop=document.getElementById('sidebar-backdrop');
    if(sidebar) sidebar.classList.remove('open');
    if(backdrop) backdrop.classList.remove('show');
  }
});

/* =========================================================
   UTIL
========================================================= */
/* Upgrades any service entries saved before multi-service / GST invoicing was
   added (single category+amount) into the new items[] based schema, so old
   data keeps working seamlessly. */
async function migrateServices(){
  let changed = false;
  SERVICES = SERVICES.map(s=>{
    if(s.items && s.items.length) return s;
    changed = true;
    const amt = Number(s.amount||0);
    return {
      ...s,
      items: [{ category: s.category||'Other', name: s.name||'', appno: s.appno||'', qty:1, rate: amt, gstRate:0, taxable: amt, gst:0, amount: amt }],
      taxable: amt, gst: 0
    };
  });
  if(changed) await sset(KEY.SERVICES, SERVICES);
  if(window.__DE_APP_STATE) window.__DE_APP_STATE.services = SERVICES;
}
// BUGFIX: Date#toISOString() returns the UTC date, which is wrong for IST
// (UTC+5:30) between 00:00 and 05:29 local time — it would show *yesterday's*
// date. Build the date string from local Y/M/D components instead. This was
// previously only applied to todayStr() itself, while the dashboard's 7-day
// sparkline and week-over-week comparison still used
// `d.toISOString().slice(0,10)` directly and could silently misattribute a
// day's revenue near local midnight — dateStrLocal() is now the single
// source of truth so every date-to-string conversion in the app is
// consistent.
function dateStrLocal(d){
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,'0');
  const day = String(d.getDate()).padStart(2,'0');
  return `${y}-${m}-${day}`;
}
function todayStr(){ return dateStrLocal(new Date()); }
const NUM_WORDS_ONES = ['','One','Two','Three','Four','Five','Six','Seven','Eight','Nine','Ten','Eleven','Twelve','Thirteen','Fourteen','Fifteen','Sixteen','Seventeen','Eighteen','Nineteen'];
const NUM_WORDS_TENS = ['','','Twenty','Thirty','Forty','Fifty','Sixty','Seventy','Eighty','Ninety'];
function numWordsBelow1000(n){
  let str = '';
  if(n>=100){ str += NUM_WORDS_ONES[Math.floor(n/100)]+' Hundred '; n%=100; }
  if(n>=20){ str += NUM_WORDS_TENS[Math.floor(n/10)]+' '; n%=10; }
  if(n>0) str += NUM_WORDS_ONES[n]+' ';
  return str.trim();
}
/* Converts a rupee amount into Indian-style words (lakh/crore), used on the
   printed GST invoice — a nice finishing touch on a formal invoice. */
function numberToWordsINR(amount){
  let n = Math.round(Number(amount||0));
  if(n===0) return 'Zero Rupees only';
  const parts = [];
  const crore = Math.floor(n/10000000); n%=10000000;
  const lakh = Math.floor(n/100000); n%=100000;
  const thousand = Math.floor(n/1000); n%=1000;
  const rest = n;
  if(crore) parts.push(numWordsBelow1000(crore)+' Crore');
  if(lakh) parts.push(numWordsBelow1000(lakh)+' Lakh');
  if(thousand) parts.push(numWordsBelow1000(thousand)+' Thousand');
  if(rest) parts.push(numWordsBelow1000(rest));
  return (parts.join(' ')+' Rupees only').replace(/\s+/g,' ').trim();
}
function uid(prefix){ return prefix + Math.random().toString(36).slice(2,7).toUpperCase(); }
function getDeviceId(){
  const key='de_device_id'; let id='';
  try{ id=localStorage.getItem(key)||''; }catch(e){}
  if(!id){ id='DEV-'+Math.random().toString(36).slice(2,8).toUpperCase(); try{ localStorage.setItem(key,id); }catch(e){} }
  return id;
}
const DEVICE_ID = getDeviceId();
function newOperationId(){ return 'OP-' + (crypto?.randomUUID ? crypto.randomUUID() : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`); }
function cloudActorId(){ return (_fb && _fb.auth && _fb.auth.currentUser && _fb.auth.currentUser.uid) || DEVICE_ID; }
function localUniqueReceiptNo(){
  const year=new Date().getFullYear();
  return `DESC-${year}-L-${Date.now().toString(36).toUpperCase()}-${DEVICE_ID.slice(-4)}-${Math.random().toString(36).slice(2,6).toUpperCase()}`;
}
async function allocateReceiptNo(){
  if(window.CloudSync && window.CloudSync.isConnected && window.CloudSync.isConnected() && _fb && _fb.db && _fb.mod){
    try{
      const mod=_fb.mod, uid=_fb.auth.currentUser.uid, ref=mod.doc(_fb.db,'businesses',uid); let next=0;
      await mod.runTransaction(_fb.db, async tx=>{
        const snap=await tx.get(ref); const current=snap.exists() ? (Number(snap.data().receiptSeq)||0) : 0;
        next=current+1; tx.set(ref,{receiptSeq:next,updatedAt:mod.serverTimestamp()},{merge:true});
      });
      RECEIPT_SEQ=Math.max(RECEIPT_SEQ,next); await sset(KEY.RECEIPT_SEQ,RECEIPT_SEQ);
      return `DESC-${new Date().getFullYear()}-${String(next).padStart(6,'0')}`;
    }catch(e){ console.warn('Atomic receipt reservation failed; using unique local receipt number',e); }
  }
  RECEIPT_SEQ+=1; await sset(KEY.RECEIPT_SEQ,RECEIPT_SEQ); return localUniqueReceiptNo();
}

// A receipt identity is immutable. This map is a local safety net for legacy
// records or a temporarily unavailable cloud sync: once a number is assigned
// to a service ID, opening the receipt again must reuse that exact number.
async function getStableReceiptNo(service){
  if(!service?.id) return '';
  const map=await sget(KEY.RECEIPT_MAP,{});
  const existing=String(service.receiptNo||map?.[service.id]||'').trim();
  if(existing){
    if(map?.[service.id]!==existing){ map[service.id]=existing; await sset(KEY.RECEIPT_MAP,map); }
    return existing;
  }
  const generated=await allocateReceiptNo();
  map[service.id]=generated;
  await sset(KEY.RECEIPT_MAP,map);
  return generated;
}
// BUGFIX: money values ran through raw floating-point arithmetic (qty*rate,
// GST%, discounts) with no rounding, so amounts like 100.1 @ 18% GST could
// print as "₹18.018000000000004" on a real GST invoice, and summed totals
// could drift a paisa away from the sum of the rounded line items shown to
// the customer. round2() is applied at every money computation, and
// fmtMoney() now always shows exactly 2 decimals so amounts never jitter.
function round2(n){ return Math.round((Number(n)||0) * 100) / 100; }
function fmtMoney(n){ return '₹' + round2(n).toLocaleString('en-IN', {minimumFractionDigits:2, maximumFractionDigits:2}); }
// BUGFIX: customer/service text fields (name, notes, service name, etc.) were
// inserted into innerHTML unescaped. A name containing "&", "<" or ">"
// (common in shop/firm names, e.g. "R&D Traders") could silently break the
// table/receipt layout. esc() neutralises HTML-significant characters.
function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
// VALIDATION HELPERS (mobile / Aadhaar / PAN)
// restrictDigits(): strips any non-digit character as the user types and
// hard-caps the length, so a mobile/Aadhaar field can never end up with
// letters, spaces or more digits than allowed — no need to wait for Save
// to catch it.
function restrictDigits(el, maxLen){
  const digitsOnly = el.value.replace(/\D/g, '').slice(0, maxLen);
  if(el.value !== digitsOnly) el.value = digitsOnly;
}
// forceUppercase(): PAN/GSTIN are always uppercase; this converts as the
// user types (the CSS text-transform was cosmetic only and didn't change
// the actual stored value), and also caps the length defensively.
function forceUppercase(el, maxLen){
  const upper = el.value.toUpperCase().slice(0, maxLen);
  if(el.value !== upper) el.value = upper;
}
// isValidMobile(): a valid Indian mobile number is exactly 10 digits and
// starts with 6-9. Also accepts (and strips) a leading +91/91/0 so a
// pasted number like "+91 98765 43210" is still recognised as valid.
function normalizeMobile(m){
  let d = String(m||'').replace(/\D/g,'');
  if(d.length===12 && d.startsWith('91')) d = d.slice(2);
  else if(d.length===11 && d.startsWith('0')) d = d.slice(1);
  return d;
}
function isValidMobile(m){
  const d = normalizeMobile(m);
  return /^[6-9]\d{9}$/.test(d);
}
function isValidAadhaar(a){ const d = String(a||'').replace(/\D/g,''); return d==='' || d.length===12; }
function isValidPAN(p){ const v = String(p||'').trim().toUpperCase(); return v==='' || /^[A-Z]{5}[0-9]{4}[A-Z]$/.test(v); }
function isValidPIN(p){ const d = String(p||'').replace(/\D/g,''); return d==='' || /^[1-9][0-9]{5}$/.test(d); }
function isValidGSTIN(g){ const v = String(g||'').trim().toUpperCase(); return v==='' || /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(v); }
function fmtDate(d){ if(!d) return '—'; const dt = new Date(d); return dt.toLocaleDateString('en-IN', {day:'2-digit',month:'short',year:'numeric'}); }
function showToast(msg, type){
  let t = document.getElementById('toast-el');
  if(!t){ t = document.createElement('div'); t.id='toast-el'; t.className='toast'; document.body.appendChild(t); }
  t.textContent = msg;
  t.className = 'toast show' + (type==='err'?' err':type==='ok'?' ok':'');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(()=> t.classList.remove('show'), 2600);
}
function closeModal(id){ document.getElementById(id).classList.remove('show'); }
function openModalEl(id){ document.getElementById(id).classList.add('show'); }
function nextCustomerId(){ CUSTOMER_SEQ += 1; sset(KEY.CUSTOMER_SEQ, CUSTOMER_SEQ); return 'DESC-CUST-' + String(CUSTOMER_SEQ).padStart(4,'0'); }
function nextServiceId(){ SERVICE_SEQ += 1; sset(KEY.SERVICE_SEQ, SERVICE_SEQ); return 'DESC-SVC-' + String(SERVICE_SEQ).padStart(4,'0'); }
function nextReceiptNo(){ const year = new Date().getFullYear(); return `DESC-${year}-` + String(RECEIPT_SEQ+1).padStart(6,'0'); }

/* =========================================================
   DASHBOARD
========================================================= */

/* =========================================================
   SMART SERVICE CENTER TOOLS
   These helpers are application-layer only; Firebase Authentication is untouched.
========================================================= */
const QUICK_SERVICE_TEMPLATES = [
  // Suggested service-centre templates. Review the rate and applicable tax before saving.
  {id:'pan-new', label:'PAN Card New Application', category:'PAN Services', rate:150, gstRate:18, aliases:['pan new','new pan','pan application']},
  {id:'pan-correction', label:'PAN Card Correction', category:'PAN Services', rate:150, gstRate:18, aliases:['pan correction','pan update']},
  {id:'pan-download', label:'PAN Card Download/Print', category:'PAN Services', rate:50, gstRate:18, aliases:['pan print','pan download']},
  {id:'aadhaar-download', label:'Aadhaar Download/Print', category:'Aadhaar Services', rate:30, gstRate:18, aliases:['aadhaar print','aadhar print']},
  {id:'aadhaar-update', label:'Aadhaar Update Assistance', category:'Aadhaar Services', rate:100, gstRate:18, aliases:['aadhaar update','aadhar update']},
  {id:'aadhaar-pvc', label:'Aadhaar PVC Print', category:'Aadhaar Services', rate:100, gstRate:18, aliases:['aadhaar pvc','pvc card']},
  {id:'voter-new', label:'Voter ID New Application', category:'Voter ID Services', rate:100, gstRate:18, aliases:['voter id','voter card new']},
  {id:'voter-correction', label:'Voter ID Correction', category:'Voter ID Services', rate:100, gstRate:18, aliases:['voter correction']},
  {id:'dl-form', label:'Driving Licence Form', category:'Driving Licence Services', rate:150, gstRate:18, aliases:['driving licence','dl form']},
  {id:'passport', label:'Passport Application Assistance', category:'Passport Services', rate:200, gstRate:18, aliases:['passport','passport form']},
  {id:'income', label:'Income Certificate', category:'Income Certificate', rate:80, gstRate:18, aliases:['income certificate']},
  {id:'caste', label:'Caste Certificate', category:'Caste Certificate', rate:80, gstRate:18, aliases:['caste certificate']},
  {id:'domicile', label:'Domicile/Residence Certificate', category:'Domicile Certificate', rate:80, gstRate:18, aliases:['domicile','residence certificate']},
  {id:'birth', label:'Birth Certificate', category:'Birth Certificate', rate:80, gstRate:18, aliases:['birth certificate']},
  {id:'death', label:'Death Certificate', category:'Death Certificate', rate:80, gstRate:18, aliases:['death certificate']},
  {id:'marriage', label:'Marriage Certificate Assistance', category:'Marriage Certificate', rate:150, gstRate:18, aliases:['marriage certificate']},
  {id:'ration', label:'Ration Card Application/Correction', category:'Ration Card Services', rate:100, gstRate:18, aliases:['ration card']},
  {id:'pension', label:'Pension Application/Status', category:'Pension Services', rate:50, gstRate:18, aliases:['pension','old age pension','widow pension']},
  {id:'scholarship', label:'Scholarship Form', category:'Scholarship Services', rate:100, gstRate:18, aliases:['scholarship']},
  {id:'ayushman', label:'Ayushman Card Assistance', category:'Ayushman Card', rate:50, gstRate:18, aliases:['ayushman card']},
  {id:'eshram', label:'e-Shram Card', category:'e-Shram Card', rate:50, gstRate:18, aliases:['e shram','eshram']},
  {id:'abha', label:'ABHA Health ID', category:'ABHA Health ID', rate:50, gstRate:18, aliases:['abha']},
  {id:'pmkisan', label:'PM-KISAN Registration/Status', category:'PM-KISAN Services', rate:50, gstRate:18, aliases:['pm kisan','pmkisan']},
  {id:'online-form', label:'Online Form Filling', category:'Online Form Filling', rate:100, gstRate:18, aliases:['online form','form filling']},
  {id:'exam-form', label:'Exam Form', category:'Exam Form', rate:100, gstRate:18, aliases:['exam form']},
  {id:'admission', label:'School/College Admission Form', category:'Admission Form', rate:100, gstRate:18, aliases:['admission form']},
  {id:'job', label:'Job Application Form', category:'Job Application', rate:100, gstRate:18, aliases:['job form','job application']},
  {id:'resume', label:'Resume/CV Making', category:'Resume/CV', rate:150, gstRate:18, aliases:['resume','cv']},
  {id:'electricity', label:'Electricity Bill Payment', category:'Electricity Bill', rate:30, gstRate:18, aliases:['electricity bill','bijli bill']},
  {id:'water', label:'Water Bill Payment', category:'Water Bill', rate:30, gstRate:18, aliases:['water bill']},
  {id:'gas', label:'Gas Booking', category:'Gas Booking', rate:30, gstRate:18, aliases:['gas booking','lpg booking']},
  {id:'recharge', label:'Mobile/DTH Recharge', category:'Mobile/DTH Recharge', rate:10, gstRate:18, aliases:['mobile recharge','dth recharge']},
  {id:'fastag', label:'FASTag Recharge', category:'FASTag Recharge', rate:20, gstRate:18, aliases:['fastag']},
  {id:'banking', label:'Banking Form Assistance', category:'Banking Services', rate:50, gstRate:18, aliases:['banking','bank form']},
  {id:'insurance', label:'Insurance Premium Assistance', category:'Insurance Services', rate:50, gstRate:18, aliases:['insurance']},
  {id:'ticket', label:'Train/Bus Ticket Booking', category:'Ticket Booking', rate:50, gstRate:18, aliases:['ticket booking','train ticket','bus ticket']},
  {id:'udyam', label:'Udyam/MSME Registration', category:'Udyam/MSME Registration', rate:200, gstRate:18, aliases:['udyam','msme']},
  {id:'gst', label:'GST Registration Assistance', category:'GST Services', rate:300, gstRate:18, aliases:['gst registration']},
  {id:'fssai', label:'FSSAI Registration Assistance', category:'FSSAI Services', rate:200, gstRate:18, aliases:['fssai','food licence']},
  {id:'dsc', label:'Digital Signature Assistance', category:'Digital Signature', rate:200, gstRate:18, aliases:['digital signature','dsc']},
  {id:'print', label:'Printing/Scanning', category:'Printing & Scanning', rate:10, gstRate:18, aliases:['print','scan']},
  {id:'photo', label:'Passport Photo/Photo Editing', category:'Photo & Design', rate:50, gstRate:18, aliases:['passport photo','photo editing']},
  {id:'lamination', label:'Lamination', category:'Lamination', rate:30, gstRate:18, aliases:['lamination']},
  {id:'typing', label:'Hindi/English Typing', category:'Typing & Translation', rate:50, gstRate:18, aliases:['typing','translation']},
  {id:'pdf', label:'PDF Merge/Compress/Upload', category:'PDF Services', rate:30, gstRate:18, aliases:['pdf merge','pdf compress','pdf upload']},
  {id:'digilocker', label:'Email/DigiLocker Assistance', category:'Email & DigiLocker', rate:50, gstRate:18, aliases:['digilocker','email']},
  {id:'police-verification', label:'Police Verification Assistance', category:'Police Verification', rate:100, gstRate:18, aliases:['police verification']},
  {id:'character', label:'Character Certificate Assistance', category:'Character Certificate', rate:100, gstRate:18, aliases:['character certificate']},
  {id:'affidavit', label:'Affidavit/Notary Document Assistance', category:'Affidavit/Notary Assistance', rate:150, gstRate:18, aliases:['affidavit','notary']},
  {id:'land-record', label:'Land Record/Khasra-Khatauni Download', category:'Land Record/Khasra-Khatauni', rate:50, gstRate:18, aliases:['khasra','khatauni','land record']},
  {id:'land-map', label:'Land Map/Naksha Download', category:'Land Map/Naksha', rate:50, gstRate:18, aliases:['land map','naksha']},
  {id:'mutation', label:'Mutation Application Assistance', category:'Mutation Application', rate:150, gstRate:18, aliases:['mutation','dakhil kharij']},
  {id:'rc', label:'RC Download/Print', category:'RC Download/Print', rate:50, gstRate:18, aliases:['rc print','vehicle rc']},
  {id:'vehicle-insurance', label:'Vehicle Insurance Assistance', category:'Vehicle Insurance', rate:100, gstRate:18, aliases:['vehicle insurance']},
  {id:'challan', label:'E-Challan Check/Print', category:'E-Challan Check', rate:30, gstRate:18, aliases:['e challan','challan']},
  {id:'puc', label:'PUC Certificate Assistance', category:'PUC Certificate', rate:50, gstRate:18, aliases:['puc']},
  {id:'hospital', label:'Hospital Appointment Assistance', category:'Hospital Appointment', rate:50, gstRate:18, aliases:['hospital appointment']},
  {id:'lab-report', label:'Lab Report Download/Print', category:'Lab Report Download', rate:30, gstRate:18, aliases:['lab report']},
  {id:'new-connection', label:'Electricity New Connection Form', category:'Electricity New Connection', rate:100, gstRate:18, aliases:['new electricity connection']},
  {id:'electricity-name', label:'Electricity Name Correction', category:'Electricity Name Correction', rate:100, gstRate:18, aliases:['electricity name correction']},
  {id:'flight-checkin', label:'Flight Web Check-in Assistance', category:'Flight Check-in Assistance', rate:100, gstRate:18, aliases:['flight checkin']},
  {id:'hotel', label:'Hotel Booking Assistance', category:'Hotel Booking Assistance', rate:100, gstRate:18, aliases:['hotel booking']},
  {id:'poster', label:'Poster/Banner Design', category:'Poster/Banner Design', rate:300, gstRate:18, aliases:['poster','banner design']},
  {id:'visiting-card', label:'Visiting Card Design', category:'Visiting Card Design', rate:150, gstRate:18, aliases:['visiting card']},
  {id:'logo', label:'Logo Design', category:'Logo Design', rate:300, gstRate:18, aliases:['logo design']},
  {id:'social-post', label:'Social Media Post Design', category:'Social Media Post', rate:150, gstRate:18, aliases:['social media post']},
  {id:'data-entry', label:'Data Entry Work', category:'Data Entry', rate:100, gstRate:18, aliases:['data entry']},
  {id:'payment-qr', label:'Online Payment QR Setup', category:'Online Payment QR', rate:100, gstRate:18, aliases:['payment qr','upi qr']}
];
function normalizeServiceText(value){
  return String(value||'').trim().toLowerCase().replace(/[^a-z0-9]+/g,' ').replace(/\s+/g,' ');
}
function findQuickServiceTemplate(value){
  const needle=normalizeServiceText(value);
  if(!needle) return null;
  return QUICK_SERVICE_TEMPLATES.find(t=>{
    const terms=[t.label,...(t.aliases||[])].map(normalizeServiceText);
    return terms.some(term=>term===needle || (term.length>=5 && (needle.includes(term) || term.includes(needle))));
  }) || null;
}
function quickServiceTemplate(templateId){
  const t=QUICK_SERVICE_TEMPLATES.find(x=>x.id===templateId);
  if(!t){ showToast('Service template not found','err'); return; }
  openServiceModal();
  svcItems=[{uid:makeItemUid(),category:t.category,name:t.label,appno:'',qty:1,rate:t.rate,gstRate:t.gstRate}];
  renderServiceItemsEditor();
  showToast(`${t.label} template loaded — review rate before saving`,'ok');
}
function addQuickServiceTemplate(templateId){
  const t=QUICK_SERVICE_TEMPLATES.find(x=>x.id===templateId);
  if(!t){ showToast('Service template not found','err'); return; }
  const blank=svcItems.length===1 && isEmptyServiceItem(svcItems[0]);
  const item={uid:makeItemUid(),category:t.category,name:t.label,appno:'',qty:1,rate:t.rate,gstRate:t.gstRate};
  if(blank) svcItems=[item]; else svcItems.push(item);
  renderServiceItemsEditor();
  showToast(`${t.label} added — review the rate before saving`,'ok');
}
function smartDueForService(s){
  const total=Number(s?.amount||0);
  const paid=Number(s?.paidAmount||0);
  return Math.max(0, round2(total-paid));
}
function updatePaymentDuePreview(){
  const amount=svcItems.reduce((a,it)=>a+itemLineTotal(it),0);
  const discount=computeDiscount(amount, val('sf-discount'), val('sf-discount-type'));
  const grand=Math.max(0,round2(amount-discount));
  const paid=Math.max(0,Number(val('sf-paid')||0));
  const due=Math.max(0,round2(grand-paid));
  const el=document.getElementById('sf-due-preview');
  if(el) el.textContent=`Due: ${fmtMoney(due)}`;
  const status=document.getElementById('sf-paystatus');
  if(status && !status.dataset.manual){
    status.value=paid>=grand && grand>0?'Paid':paid>0?'Partial':'Pending';
  }
}
function setPaymentStatusManual(){
  const el=document.getElementById('sf-paystatus'); if(el) el.dataset.manual='1';
}
function smartDashboardActions(){
  const el=document.getElementById('dash-action-required'); if(!el) return;
  const today=todayStr();
  const overdue=SERVICES.filter(s=>s.expected && s.expected<today && s.workstatus!=='Completed');
  const due=SERVICES.filter(s=>smartDueForService(s)>0).sort((a,b)=>smartDueForService(b)-smartDueForService(a));
  const top=[];
  overdue.slice(0,5).forEach(s=>top.push({type:'Overdue',s,amount:smartDueForService(s)}));
  due.slice(0,5).forEach(s=>{if(!top.some(x=>x.s.id===s.id)) top.push({type:'Payment due',s,amount:smartDueForService(s)});});
  const unique=top.slice(0,4);
  el.innerHTML=unique.length ? unique.map(x=>{
    const c=getCustomer(x.s.customerId);
    const service=serviceLabel(x.s);
    const meta=x.type==='Overdue' ? `Expected ${esc(x.s.expected||'—')} · ${esc(service)}` : `${esc(service)} · ${esc(x.s.workstatus||'Pending')}`;
    return `<button class="dashboard-action-row" onclick="openReceipt('${escAttr(x.s.id)}')">
      <span><span class="dashboard-action-name">${esc(x.type)} · ${esc(c?c.name:'Customer')}</span><span class="dashboard-action-meta">${meta}</span></span>
      <strong class="dashboard-action-amount">${fmtMoney(x.amount)}</strong>
    </button>`;
  }).join('') : '<div class="dashboard-empty">✓ Nothing needs attention right now</div>';
}

function statDelta(curr, prev){
  // Small reusable helper: turns a today-vs-yesterday pair into a badge.
  // Purely presentational — does not change how curr/prev are computed.
  if(prev<=0 && curr<=0) return '';
  if(prev<=0) return `<span class="stat-delta up">▲ New</span>`;
  const pct = Math.round(((curr-prev)/prev)*100);
  if(pct===0) return `<span class="stat-delta flat">– Same as yesterday</span>`;
  const up = pct>0;
  return `<span class="stat-delta ${up?'up':'down'}">${up?'▲':'▼'} ${Math.abs(pct)}%</span>`;
}

function serviceRevenueAmount(service){
  const total=Number(service?.amount||0);
  const items=serviceItems(service);
  const cashPrincipal=items.reduce((sum,it)=>sum+(isCashService(it)?Number(it.rate||0):0),0);
  if(Number.isFinite(total)) return round2(Math.max(0,total-cashPrincipal));
  return round2(items.reduce((sum,it)=>sum+(isCashService(it)?Number(it.serviceCharge||0):Number(it.amount||itemLineTotal(it)||0)),0));
}

function renderDashboard(){
  const today = todayStr();
  const yesterday = dateStrLocal(new Date(Date.now()-86400000));
  const todaysCustomers = CUSTOMERS.filter(c=>c.regdate===today).length;
  const yesterdaysCustomers = CUSTOMERS.filter(c=>c.regdate===yesterday).length;
  const todaysServices = SERVICES.filter(s=>s.date===today);
  const yesterdaysServices = SERVICES.filter(s=>s.date===yesterday);
  const todaysIncome = todaysServices.reduce((a,s)=>a+serviceRevenueAmount(s),0);
  const yesterdaysIncome = yesterdaysServices.reduce((a,s)=>a+serviceRevenueAmount(s),0);
  const now = new Date();
  const monthlyIncome = SERVICES.filter(s=>{ const d=localDateFromStr(s.date); return d.getMonth()===now.getMonth() && d.getFullYear()===now.getFullYear(); })
    .reduce((a,s)=>a+serviceRevenueAmount(s),0);
  const pending = SERVICES.filter(s=>s.workstatus!=='Completed').length;
  const completed = SERVICES.filter(s=>s.workstatus==='Completed').length;
  const pendingToday = todaysServices.filter(s=>s.workstatus!=='Completed').length;

  const stats = [
    {lbl:'Today’s customers', val:todaysCustomers, sub:`${CUSTOMERS.length} total`, accent:'var(--blue)', delta:statDelta(todaysCustomers,yesterdaysCustomers)},
    {lbl:'Total customers', val:CUSTOMERS.length, sub:'Registered customers', accent:'var(--navy)'},
    {lbl:'Today’s revenue', val:fmtMoney(todaysIncome), sub:`${todaysServices.length} service${todaysServices.length===1?'':'s'} today`, accent:'var(--success)', delta:statDelta(todaysIncome,yesterdaysIncome)},
    {lbl:'This month', val:fmtMoney(monthlyIncome), sub:'Current month revenue', accent:'var(--success)'},
    {lbl:'Pending work', val:pending, sub:`${pendingToday} due from today`, accent:'var(--warn)'},
    {lbl:'Completed work', val:completed, sub:'All-time completed', accent:'var(--success)'},
  ];
  document.getElementById('dash-stats').innerHTML = stats.map(s=>`
    <div class="stat-card" style="--accent:${s.accent}">
      <div class="lbl">${s.lbl}</div><div class="val">${s.val}${s.delta||''}</div><div class="sub">${s.sub}</div>
    </div>`).join('');

  window._dashLastRenderedDate = today;

  const recent = [...SERVICES].sort((a,b)=> (b.createdAt||0)-(a.createdAt||0)).slice(0,8);
  document.getElementById('dash-recent').innerHTML = recent.length ? recent.map(s=>{
    const cust = getCustomer(s.customerId);
    return `<tr><td>${esc(cust?cust.name:'—')}</td><td>${esc(serviceLabel(s))}</td><td>${fmtMoney(s.amount)}</td><td>${statusPill(s.workstatus)}</td></tr>`;
  }).join('') : `<tr><td colspan="4" class="empty-row">No activity yet — add your first service entry.</td></tr>`;

  const catMap = {};
  SERVICES.forEach(s=>serviceItems(s).forEach(it=>{
    const cat = it.category || 'Other';
    catMap[cat] = catMap[cat] || {count:0, rev:0};
    catMap[cat].count++;
    catMap[cat].rev += Number(it.amount!=null ? it.amount : (it.qty||1)*(it.rate||0));
  }));
  const rows = Object.entries(catMap).sort((a,b)=>b[1].rev-a[1].rev);
  const perf=document.getElementById('dash-service-performance');
  if(perf){
    const top=rows.slice(0,6);
    const maxRev=Math.max(...top.map(([,v])=>v.rev),1);
    perf.innerHTML=top.length ? top.map(([cat,v])=>`
      <div class="service-performance-row">
        <div class="service-performance-main">
          <div class="service-performance-label"><span>${esc(cat)}</span><span>${fmtMoney(v.rev)}</span></div>
          <div class="service-performance-track"><div class="service-performance-fill" style="width:${Math.max(4,Math.round((v.rev/maxRev)*100))}%"></div></div>
        </div>
        <div class="service-performance-count">${v.count}</div>
      </div>`).join('') : '<div class="dashboard-empty">No service data yet</div>';
  }

  smartDashboardActions();
  renderSmartDashboardInsights();
  renderDashboardFollowups();
  renderCustomerFeedback();
  renderCustomerReceiptMessages();
  applyDashboardWidgets();
}

function renderSmartDashboardInsights(){
  const el=document.getElementById('dash-smart-insights'); if(!el) return;
  const now=new Date(), month=now.getMonth(), year=now.getFullYear();
  const monthServices=SERVICES.filter(s=>{const d=localDateFromStr(s.date);return d.getMonth()===month&&d.getFullYear()===year;});
  const revenue=monthServices.reduce((a,s)=>a+Number(s.amount||0),0);
  const avg=monthServices.length?revenue/monthServices.length:0;
  const topCustMap={}; SERVICES.forEach(s=>{const c=getCustomer(s.customerId); if(c){topCustMap[c.id]=(topCustMap[c.id]||0)+Number(s.amount||0);}});
  const topCust=Object.entries(topCustMap).sort((a,b)=>b[1]-a[1])[0];
  const pending=SERVICES.filter(s=>s.workstatus!=='Completed').length;
  const due=SERVICES.reduce((a,s)=>a+smartDueForService(s),0);
  const insights=[
    ['This month',fmtMoney(revenue),`${monthServices.length} service entr${monthServices.length===1?'y':'ies'}`],
    ['Average ticket',fmtMoney(avg),monthServices.length?'Per service':'No services yet'],
    ['Pending work',String(pending),pending?'Needs attention':'All work completed'],
    ['Outstanding',fmtMoney(due),due?'Payment still due':'No outstanding dues'],
  ];
  if(topCust){const c=getCustomer(topCust[0]); insights[1]=['Top customer',c?esc(c.name):'Customer',fmtMoney(topCust[1])];}
  el.innerHTML=insights.map(x=>`<div class="insight-card"><span>${x[0]}</span><strong>${x[1]}</strong><small>${x[2]}</small></div>`).join('');
}
function renderDashboardFollowups(){
  const el=document.getElementById('dash-followups'); if(!el) return;
  const today=todayStr();
  const list=SERVICES.filter(s=>s.workstatus!=='Completed' && (s.followupDate||s.expected))
    .map(s=>({...s,_follow:s.followupDate||s.expected})).sort((a,b)=>String(a._follow).localeCompare(String(b._follow))).slice(0,6);
  el.innerHTML=list.length?list.map(s=>{const c=getCustomer(s.customerId); const overdue=s._follow<today; return `<button class="followup-row" onclick="openServiceModal(getService('${escAttr(s.id)}'))"><span><b>${esc(c?c.name:'Customer')}</b><small>${esc(serviceLabel(s))} · ${fmtDate(s._follow)}</small></span><em class="${overdue?'overdue':''}">${overdue?'Overdue':'Follow-up'}</em></button>`;}).join(''):'<div class="dashboard-empty">No follow-ups scheduled</div>';
}

async function renderCustomerFeedback(){
  const el=document.getElementById('dash-feedback'); if(!el) return;
  if(!_fb?.auth?.currentUser || !_fb?.db){ el.innerHTML='<div class="dashboard-empty">Feedback will appear after Firebase sync is ready.</div>'; return; }
  try{
    await fbEnsureDataSdk();
    const uid=_fb.auth.currentUser.uid;
    const snap=await _fb.mod.getDocs(_fb.mod.collection(_fb.db,'receiptFeedback',uid,'responses'));
    const rows=snap.docs.map(d=>({id:d.id,...(d.data()||{})})).filter(x=>Number.isInteger(x.rating)&&x.rating>=1&&x.rating<=5).sort((a,b)=>cloudMillis(b.submittedAt)-cloudMillis(a.submittedAt));
    const total=rows.length;
    const avg=total ? (rows.reduce((a,x)=>a+x.rating,0)/total).toFixed(1) : '—';
    const recent=rows.slice(0,5);
    el.innerHTML=`<div class="feedback-dashboard-summary"><div><span>Average rating</span><strong>${avg}${total?' / 5':''}</strong></div><div><span>Total responses</span><strong>${total}</strong></div></div>${recent.length?`<div class="feedback-dashboard-list">${recent.map(x=>`<div class="feedback-dashboard-row"><div class="feedback-dashboard-stars" aria-label="${x.rating} out of 5">${'★'.repeat(x.rating)}<span>${'★'.repeat(5-x.rating)}</span></div><div class="feedback-dashboard-service">${esc(x.service||'Service')} · ${esc(x.receiptNo||'—')}</div>${x.comment?`<div class="feedback-dashboard-comment">“${esc(x.comment)}”</div>`:''}</div>`).join('')}</div>`:'<div class="dashboard-empty">No customer feedback received yet.</div>'}`;
  }catch(e){
    console.warn('Customer feedback dashboard load failed:',e);
    el.innerHTML='<div class="dashboard-empty">Unable to load customer feedback right now.</div>';
  }
}

async function renderCustomerReceiptMessages(){
  const el=document.getElementById('dash-receipt-messages'); if(!el) return;
  if(!_fb?.auth?.currentUser || !_fb?.db){ el.innerHTML='<div class=\"dashboard-empty\">Customer messages will appear after Firebase sync is ready.</div>'; return; }
  try{
    await fbEnsureDataSdk();
    const uid=_fb.auth.currentUser.uid;
    const snap=await _fb.mod.getDocs(_fb.mod.collection(_fb.db,'receiptMessages',uid,'messages'));
    const rows=snap.docs.map(d=>({id:d.id,...(d.data()||{})})).filter(x=>String(x.message||'').trim()).sort((a,b)=>cloudMillis(b.createdAt)-cloudMillis(a.createdAt));
    const unread=rows.filter(x=>String(x.status||'new')==='new').length;
    const recent=rows.slice(0,8);
    el.innerHTML=`<div class=\"receipt-message-summary\"><div><span>Total messages</span><strong>${rows.length}</strong></div><div><span>Unread</span><strong>${unread}</strong></div></div>${recent.length?`<div class=\"receipt-message-list\">${recent.map(x=>`<div class=\"receipt-message-row ${x.status==='new'?'is-new':''}\"><div class=\"receipt-message-top\"><strong>${esc(x.receiptNo||'—')}</strong><span>${esc(x.status==='new'?'New':'Read')}</span></div><div class=\"receipt-message-service\">${esc(x.service||'Service')} · ${esc(x.createdAt ? new Date(cloudMillis(x.createdAt)).toLocaleString('en-IN',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'}) : 'Just received')}</div><div class=\"receipt-message-text\">${esc(x.message)}</div></div>`).join('')}</div>`:'<div class=\"dashboard-empty\">No customer messages received yet.</div>'}`;
  }catch(e){
    console.warn('Customer receipt messages dashboard load failed:',e);
    el.innerHTML='<div class=\"dashboard-empty\">Unable to load customer messages right now.</div>';
  }
}

function applyDashboardWidgets(){
  const map={quick:'.dashboard-quick-panel',action:'.dashboard-action-panel',recent:'.dashboard-recent-panel',topServices:'.dashboard-top-services-panel',insights:'.dashboard-insights-panel',followups:'.dashboard-followups-panel',feedback:'.dashboard-feedback-panel',messages:'.dashboard-messages-panel'};
  Object.entries(map).forEach(([k,sel])=>{const el=document.querySelector(sel); if(el) el.classList.toggle('dashboard-widget-hidden',DASH_WIDGETS[k]===false);});
}

function refreshDashboardNow(){
  const btn = document.getElementById('dash-refresh-btn');
  if(btn){ btn.classList.add('spinning'); setTimeout(()=>btn.classList.remove('spinning'), 650); }
  renderDashboard();
  showToast('Dashboard refreshed','ok');
}

/* Print/export today's summary: builds a small printable window from data
   already computed for the dashboard (today's stats + recent activity).
   Uses the existing print stylesheet rule (@media print hides nav/panels
   we don't want on paper) — no new business logic, purely a view of
   numbers renderDashboard() already produced. */
function exportDashboardSummary(){
  const today = todayStr();
  const todaysServices = SERVICES.filter(s=>s.date===today);
  const todaysIncome = todaysServices.reduce((a,s)=>a+Number(s.amount||0),0);
  const bizName = (BIZ && BIZ.name) ? BIZ.name : 'Digital Empire Service Center';
  const rows = todaysServices.map(s=>{
    const cust = getCustomer(s.customerId);
    return `<tr><td>${esc(cust?cust.name:'—')}</td><td>${esc(serviceLabel(s))}</td><td>${fmtMoney(s.amount)}</td><td>${esc(s.workstatus||'—')}</td></tr>`;
  }).join('') || `<tr><td colspan="4" style="text-align:center;color:#777;">No service entries today</td></tr>`;
  const win = window.open('', '_blank');
  if(!win){ showToast('Please allow pop-ups to print the summary','err'); return; }
  win.document.write(`
    <html><head><title>${esc(bizName)} — Daily Summary — ${esc(today)}</title>
    <style>
      body{font-family:Arial,Helvetica,sans-serif;padding:24px;color:#111;}
      h1{font-size:18px;margin:0 0 2px;} p{margin:0 0 16px;color:#555;font-size:12px;}
      table{width:100%;border-collapse:collapse;font-size:12.5px;}
      th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #ddd;}
      th{text-transform:uppercase;font-size:10px;letter-spacing:.4px;color:#666;}
      .totals{margin-top:14px;font-size:13px;font-weight:700;}
    </style></head><body>
    <h1>${esc(bizName)} — Daily Summary</h1>
    <p>${esc(today)}</p>
    <table><thead><tr><th>Customer</th><th>Service</th><th>Amount</th><th>Status</th></tr></thead>
    <tbody>${rows}</tbody></table>
    <div class="totals">Total services today: ${todaysServices.length} &nbsp;•&nbsp; Total revenue today: ${fmtMoney(todaysIncome)}</div>
    </body></html>`);
  win.document.close();
  win.focus();
  win.print();
}

// BUGFIX: the fallback branch printed `status` straight into innerHTML with
// no escaping. Normal use only ever sets these from fixed <select> options,
// but a restored backup file (or any future caller) could carry an
// unexpected value straight into the DOM — escaping here closes that hole
// for every place statusPill() is used (dashboard, customers, services,
// reports, notifications).
function statusPill(status){
  const safe = esc(status);
  if(status==='Completed'||status==='Paid') return `<span class="pill pill-success">${safe}</span>`;
  if(status==='Processing'||status==='Partial') return `<span class="pill pill-warn">${safe}</span>`;
  if(status==='Pending') return `<span class="pill pill-danger">${safe}</span>`;
  return `<span class="pill pill-info">${safe}</span>`;
}

/* =========================================================
   CUSTOMERS
========================================================= */
function openCustomerModal(existing){
  document.getElementById('cust-modal-title').textContent = existing ? 'Edit customer' : 'Add customer';
  ['id','name','guardian','mobile','mobile2','address','village','post','tehsil','district','state','pin','aadhaar','pan','gstin','dob','gender','regdate','notes'].forEach(f=>{
    const el = document.getElementById('cf-'+f); if(el) el.value = existing ? (existing[f]||'') : (f==='regdate'? todayStr() : (f==='gender' ? 'Male' : ''));
  });
  document.getElementById('cf-photo-preview').style.display='none';
  document.getElementById('cf-photo-preview').removeAttribute('data-photo');
  document.getElementById('cf-doc-name').textContent='';
  document.getElementById('cf-doc-name').removeAttribute('data-doc');
  window.__vaultPendingDocs=[]; renderVaultPendingDocs();
  if(existing){
    document.getElementById('cf-id').value = existing.id;
    if(existing.photo){ const img = document.getElementById('cf-photo-preview'); img.src = existing.photo; img.style.display='block'; img.dataset.photo = existing.photo; }
    if(existing.docName){ document.getElementById('cf-doc-name').textContent = '📎 '+existing.docName; document.getElementById('cf-doc-name').dataset.doc = existing.docData||''; document.getElementById('cf-doc-name').dataset.docName = existing.docName; }
  } else {
    document.getElementById('cf-id').value = '';
  }
  openModalEl('customer-modal');
}
function handlePhotoUpload(e){
  const file = e.target.files[0]; if(!file) return;
  const reader = new FileReader();
  reader.onload = ()=>{ const img = document.getElementById('cf-photo-preview'); img.src = reader.result; img.style.display='block'; img.dataset.photo = reader.result; };
  reader.readAsDataURL(file);
}
function smartAutoFillCustomer(input){
  const mobile=normalizeMobile(input?.value||'');
  const status=document.getElementById('cf-autofill-status');
  if(document.getElementById('cf-id')?.value) return;
  const match=CUSTOMERS.find(c=>normalizeMobile(c.mobile)===mobile);
  if(match){
    const fields=['name','guardian','mobile2','address','village','post','tehsil','district','state','pin','aadhaar','pan','gstin','dob','gender','notes'];
    fields.forEach(f=>{const el=document.getElementById('cf-'+f); if(el && !String(el.value||'').trim()) el.value=match[f]||'';});
    if(status){status.textContent=`✓ Existing customer found: ${match.name} (${match.id})`;status.className='smart-autofill-status found';}
  }else if(status){status.textContent=mobile.length===10?'No saved customer found — enter new details.':'';status.className='smart-autofill-status';}
}
function downloadVaultDocument(customerId,index){
  const c=getCustomer(customerId), d=c?.documents?.[index]; if(!d?.data) return;
  const a=document.createElement('a'); a.href=d.data; a.download=d.name||`document-${index+1}`; document.body.appendChild(a); a.click(); a.remove();
}
function removeVaultDocument(customerId,index){
  const c=getCustomer(customerId); if(!c||!Array.isArray(c.documents)) return;
  c.documents.splice(index,1); c.updatedAt=Date.now(); sset(KEY.CUSTOMERS,CUSTOMERS).then(()=>{rebuildIndexes();renderCustomers();viewCustomer(customerId);showToast('Document removed','ok');});
}
function handleVaultUpload(e){
  const files=Array.from(e.target.files||[]); if(!files.length) return;
  const list=document.getElementById('cf-doc-vault-list'); const pending=window.__vaultPendingDocs||[];
  let left=files.length;
  files.forEach(file=>{
    if(file.size>8*1024*1024){left--;showToast(`${file.name} is larger than 8 MB`,'err');return;}
    const reader=new FileReader(); reader.onload=()=>{pending.push({name:file.name,type:file.type,data:reader.result,addedAt:Date.now()}); left--; if(left===0){window.__vaultPendingDocs=pending;renderVaultPendingDocs();}}; reader.readAsDataURL(file);
  });
  e.target.value='';
}
function renderVaultPendingDocs(){
  const el=document.getElementById('cf-doc-vault-list'); if(!el) return; const arr=window.__vaultPendingDocs||[];
  el.innerHTML=arr.length?arr.map((d,i)=>`<span class="vault-file-chip">📎 ${esc(d.name)} <button type="button" onclick="window.__vaultPendingDocs.splice(${i},1);renderVaultPendingDocs()">×</button></span>`).join(''):'<span class="vault-empty">No new documents selected</span>';
}

function handleDocUpload(e){
  const file = e.target.files[0]; if(!file) return;
  const reader = new FileReader();
  reader.onload = ()=>{ const d = document.getElementById('cf-doc-name'); d.textContent = '📎 '+file.name; d.dataset.doc = reader.result; d.dataset.docName = file.name; };
  reader.readAsDataURL(file);
}
// BUGFIX: the Save buttons had no guard against a fast double-click (or a
// slow device where the first click hasn't visually registered yet), which
// could create two duplicate customer records from one click. withSaveGuard()
// disables the triggering button for the duration of the async save.
async function withSaveGuard(btnSelector, fn){
  const btn = typeof btnSelector === 'string' ? document.querySelector(btnSelector) : btnSelector;
  if(btn){ if(btn.disabled) return; btn.disabled = true; }
  try{ await fn(); }
  finally{ if(btn) btn.disabled = false; }
}
async function saveCustomer(){
  await withSaveGuard('#customer-modal .btn-primary', async ()=>{
  const name = document.getElementById('cf-name').value.trim();
  const mobileEl = document.getElementById('cf-mobile');
  const mobile2El = document.getElementById('cf-mobile2');
  const mobile = normalizeMobile(mobileEl.value);
  const mobile2 = normalizeMobile(mobile2El.value);
  if(!name){ showToast('Name is required', 'err'); return; }
  if(!mobileEl.value.trim()){ showToast('Mobile number is required', 'err'); mobileEl.focus(); return; }
  // BUGFIX: mobile number was accepted as-is with no length/format check,
  // so a customer could be saved with fewer or more than 10 digits, or
  // non-numeric junk. Now it must be exactly 10 digits and start 6-9
  // (standard Indian mobile format) — same rule applies to the alternate
  // mobile number, if one is entered.
  if(!isValidMobile(mobile)){ showToast('Enter a valid 10-digit mobile number (should start with 6-9)', 'err'); mobileEl.focus(); return; }
  if(mobile2El.value.trim() && !isValidMobile(mobile2)){ showToast('Alternate mobile number must be a valid 10-digit number (should start with 6-9)', 'err'); mobile2El.focus(); return; }
  if(mobile2 && mobile2===mobile){ showToast('Alternate mobile number cannot be the same as the mobile number', 'err'); mobile2El.focus(); return; }
  const aadhaar = val('cf-aadhaar');
  if(!isValidAadhaar(aadhaar)){ showToast('Aadhaar number must be exactly 12 digits', 'err'); document.getElementById('cf-aadhaar').focus(); return; }
  const pan = val('cf-pan');
  if(!isValidPAN(pan)){ showToast('Enter a valid PAN (format: ABCDE1234F)', 'err'); document.getElementById('cf-pan').focus(); return; }
  const pin = val('cf-pin');
  if(!isValidPIN(pin)){ showToast('PIN code must be a valid 6-digit code', 'err'); document.getElementById('cf-pin').focus(); return; }
  const gstin = val('cf-gstin');
  if(!isValidGSTIN(gstin)){ showToast('Enter a valid 15-character GSTIN (e.g. 09ABCDE1234F1Z5)', 'err'); document.getElementById('cf-gstin').focus(); return; }
  const id = document.getElementById('cf-id').value;
  // BUGFIX: there was no check for an existing customer already holding the
  // same mobile number, so the same person could silently get added twice
  // (e.g. two clerks entering the same walk-in customer). This doesn't
  // block saving — a shared family/shop number is legitimate — but it warns
  // and lets the user confirm before creating a duplicate record.
  const dupe = CUSTOMERS.find(c => c.id!==id && (c.mobile===mobile || (mobile2 && (c.mobile===mobile2 || c.mobile2===mobile || (c.mobile2 && c.mobile2===mobile2)))));
  if(dupe && !confirm(`A customer named "${dupe.name}" (${dupe.id}) already has this mobile number. Save anyway?`)) return;
  const photoEl = document.getElementById('cf-photo-preview');
  const docEl = document.getElementById('cf-doc-name');
  const data = {
    id: id || nextCustomerId(),
    name, guardian: val('cf-guardian'), mobile, mobile2,
    address: val('cf-address'), village: val('cf-village'), post: val('cf-post'), tehsil: val('cf-tehsil'),
    district: val('cf-district'), state: val('cf-state'), pin,
    aadhaar, pan, gstin: gstin.toUpperCase(), dob: val('cf-dob'), gender: val('cf-gender'),
    regdate: val('cf-regdate') || todayStr(), notes: val('cf-notes'),
    photo: photoEl.dataset.photo || (id ? (CUSTOMERS.find(c=>c.id===id)||{}).photo : '') || '',
    docData: docEl.dataset.doc || (id ? (CUSTOMERS.find(c=>c.id===id)||{}).docData : '') || '',
    docName: docEl.dataset.docName || (id ? (CUSTOMERS.find(c=>c.id===id)||{}).docName : '') || '',
    documents: [...((id ? (CUSTOMERS.find(c=>c.id===id)||{}).documents : [])||[]), ...(window.__vaultPendingDocs||[])],
    createdAt: id ? (CUSTOMERS.find(c=>c.id===id)||{}).createdAt || Date.now() : Date.now(),
    updatedAt: Date.now(), updatedBy: cloudActorId(),
    revision: Number((id && CUSTOMERS.find(c=>c.id===id)?.revision)||0) + 1,
    operationId: newOperationId(), deviceId: DEVICE_ID,
  };
  if(id){
    const idx = CUSTOMERS.findIndex(c=>c.id===id);
    CUSTOMERS[idx] = data;
  } else {
    CUSTOMERS.push(data);
  }
  if(window.__DE_APP_STATE) window.__DE_APP_STATE.customers = CUSTOMERS;
  await sset(KEY.CUSTOMERS, CUSTOMERS);
  rebuildIndexes();
  closeModal('customer-modal');
  renderCustomers(); renderDashboard();
  showToast('Customer saved', 'ok');
  });
}
function val(id){ const el = document.getElementById(id); return el ? el.value.trim() : ''; }
// PERF: cust-search / svc-search used to call render*() directly on every
// keystroke, which re-filters the *entire* customer/service array and
// rebuilds the visible table's innerHTML on every single character typed.
// With a few hundred+ records this made typing feel laggy. debounce() waits
// for a short pause (200ms) in typing before actually re-rendering, so fast
// typists don't trigger dozens of full re-renders for one search term.
const _debounceTimers = {};
function debounce(key, fn, delay){
  clearTimeout(_debounceTimers[key]);
  _debounceTimers[key] = setTimeout(fn, delay || 200);
}
/* ---- lightweight pagination (keeps the UI fast even with thousands of records) ---- */
const PAGE_SIZE = 40;
let custPage = 1, svcPage = 1;
function paginationHTML(total, page, perPage, fnName){
  const pages = Math.max(1, Math.ceil(total/perPage));
  if(pages<=1) return '';
  return `<div class="pagination">
    <button class="btn btn-ghost btn-sm" ${page<=1?'disabled':''} onclick="${fnName}(${page-1})">‹ Prev</button>
    <span class="pg-info">Page ${page} of ${pages} &nbsp;(${total} total)</span>
    <button class="btn btn-ghost btn-sm" ${page>=pages?'disabled':''} onclick="${fnName}(${page+1})">Next ›</button>
  </div>`;
}
function deleteCustomer(id){
  if(!confirm('Delete this customer? This cannot be undone.')) return;
  CUSTOMERS = CUSTOMERS.filter(c=>c.id!==id);
  if(window.__DE_APP_STATE) window.__DE_APP_STATE.customers = CUSTOMERS;
  sset(KEY.CUSTOMERS, CUSTOMERS);
  rebuildIndexes();
  renderCustomers(); renderDashboard();
  showToast('Customer deleted', 'ok');
}
function renderCustomers(page){
  custPage = page || 1;
  const q = (document.getElementById('cust-search').value||'').toLowerCase();
  const filtered = CUSTOMERS.filter(c=>{
    if(!q) return true;
    return [c.id,c.name,c.mobile,c.aadhaar,c.pan].some(f=>(f||'').toLowerCase().includes(q));
  });
  const total = filtered.length;
  const start = (custPage-1)*PAGE_SIZE;
  const rows = filtered.slice(start, start+PAGE_SIZE);
  document.getElementById('cust-pagination').innerHTML = paginationHTML(total, custPage, PAGE_SIZE, 'renderCustomers');
  document.getElementById('cust-table').innerHTML = rows.length ? rows.map(c=>`
    <tr>
      <td class="mono">${c.id}</td>
      <td>${esc(c.name)}</td>
      <td>${esc(c.guardian)||'—'}</td>
      <td>${esc(c.mobile)}</td>
      <td>${esc([c.village,c.district].filter(Boolean).join(', '))||'—'}</td>
      <td>${fmtDate(c.regdate)}</td>
      <td>
        <button class="action-icon" title="View" onclick="viewCustomer('${escAttr(c.id)}')">👁</button>
        <button class="action-icon" title="Edit" onclick="openCustomerModal(CUSTOMERS.find(x=>x.id==='${c.id}'))">✎</button>
        <button class="action-icon danger" title="Delete" onclick="deleteCustomer('${escAttr(c.id)}')">🗑</button>
      </td>
    </tr>
  `).join('') : `<tr><td colspan="7" class="empty-row">No customers found. Click "Add customer" to get started.</td></tr>`;
}
async function quickInvoiceForCustomer(customerId){
  const c = getCustomer(customerId);
  if(!c){ showToast('Customer not found', 'err'); return; }
  openServiceModal();
  const sel = document.getElementById('sf-customer');
  if(sel){ sel.value = c.id; sel.dispatchEvent(new Event('change', {bubbles:true})); }
  showToast(`New invoice ready for ${c.name}`, 'ok');
}
async function copyCustomerMobile(customerId){
  const c = getCustomer(customerId);
  if(!c || !c.mobile){ showToast('No mobile number available', 'err'); return; }
  try{
    await navigator.clipboard.writeText(String(c.mobile));
    showToast('Mobile number copied', 'ok');
  }catch(e){
    const ta=document.createElement('textarea'); ta.value=String(c.mobile); ta.style.position='fixed'; ta.style.opacity='0'; document.body.appendChild(ta); ta.select();
    try{ document.execCommand('copy'); showToast('Mobile number copied', 'ok'); }catch(err){ showToast('Could not copy mobile number', 'err'); }
    ta.remove();
  }
}
function viewCustomer(id){
  const c = CUSTOMERS.find(x=>x.id===id); if(!c) return;
  const hist = SERVICES.filter(s=>s.customerId===id);
  document.getElementById('profile-body').innerHTML = `
    <div style="display:flex;gap:16px;margin-bottom:16px;">
      ${c.photo ? `<img src="${escAttr(c.photo)}" class="thumb" style="width:84px;height:84px;">` : `<div class="thumb" style="width:84px;height:84px;display:flex;align-items:center;justify-content:center;background:var(--sky);color:var(--blue);font-size:26px;font-weight:700;">${esc((c.name||'?').charAt(0))}</div>`}
      <div>
        <h3 style="margin:0 0 3px;">${esc(c.name)}</h3>
        <div class="mono" style="font-size:12px;color:var(--ink-soft);">${esc(c.id)}</div>
        <div style="font-size:13px;margin-top:4px;">${esc(c.mobile)}${c.mobile2? ' / '+esc(c.mobile2):''}</div>
        <div style="display:flex;gap:7px;flex-wrap:wrap;margin-top:9px;">
          <button class="btn btn-primary btn-sm" type="button" onclick="quickInvoiceForCustomer('${escAttr(c.id)}')">＋ Quick invoice</button>
          <button class="btn btn-ghost btn-sm" type="button" onclick="copyCustomerMobile('${escAttr(c.id)}')">Copy mobile</button>
        </div>
      </div>
    </div>
    <div class="grid2" style="font-size:13px;">
      <div><b>Father/Husband:</b> ${esc(c.guardian)||'—'}</div>
      <div><b>Gender:</b> ${esc(c.gender)||'—'}</div>
      <div><b>DOB:</b> ${fmtDate(c.dob)}</div>
      <div><b>Registered:</b> ${fmtDate(c.regdate)}</div>
      <div><b>Aadhaar:</b> ${esc(c.aadhaar)||'—'}</div>
      <div><b>PAN:</b> ${esc(c.pan)||'—'}</div>
      <div style="grid-column:1/-1;"><b>Address:</b> ${esc([c.address,c.village,c.post,c.tehsil,c.district,c.state,c.pin].filter(Boolean).join(', '))||'—'}</div>
      ${c.notes ? `<div style="grid-column:1/-1;"><b>Notes:</b> ${esc(c.notes)}</div>` : ''}
      ${c.docName ? `<div style="grid-column:1/-1;"><b>Document:</b> 📎 ${esc(c.docName)}</div>` : ''}
    </div>
    <h4 style="margin:18px 0 8px;">Document vault</h4>
    <div class="vault-view-list">${(c.documents||[]).length ? (c.documents||[]).map((d,i)=>`<div class="vault-view-row"><span>📎 ${esc(d.name)}</span><button class="btn btn-ghost btn-sm" type="button" onclick="downloadVaultDocument('${escAttr(c.id)}',${i})">Download</button><button class="action-icon danger" type="button" title="Remove" onclick="removeVaultDocument('${escAttr(c.id)}',${i})">×</button></div>`).join('') : '<div class="vault-empty">No documents saved for this customer.</div>'}</div>
    <h4 style="margin:18px 0 8px;">Service history</h4>
    <div class="table-wrap"><table><thead><tr><th>Svc ID</th><th>Services</th><th>Amount</th><th>Payment</th><th>Work</th><th>Date</th></tr></thead>
    <tbody>${hist.length ? hist.map(s=>`<tr><td class="mono">${s.id}</td><td>${esc(serviceLabel(s))}</td><td>${fmtMoney(s.amount)}</td><td>${statusPill(s.paystatus)}</td><td>${statusPill(s.workstatus)}</td><td>${fmtDate(s.date)}</td></tr>`).join('') : `<tr><td colspan="6" class="empty-row">No services recorded yet.</td></tr>`}</tbody></table></div>
  `;
  openModalEl('profile-modal');
}

/* =========================================================
   SERVICES
========================================================= */
const CATEGORY_LIST = [
  'PAN Services','Aadhaar Services','Voter ID Services','Driving Licence Services','Passport Services',
  'Income Certificate','Caste Certificate','Domicile Certificate','Birth Certificate','Death Certificate',
  'Marriage Certificate','Ration Card Services','Family ID Services','Pension Services','Scholarship Services',
  'Ayushman Card','e-Shram Card','ABHA Health ID','PM-KISAN Services','Government Scheme Services',
  'Online Form Filling','Exam Form','Admission Form','Job Application','Resume/CV',
  'Electricity Bill','Water Bill','Gas Booking','Mobile/DTH Recharge','FASTag Recharge',
  'Banking Services','Cash Withdrawal','Cash Deposit','Insurance Services','Ticket Booking','Travel Services',
  'Udyam/MSME Registration','GST Services','FSSAI Services','Trade Licence',
  'Digital Signature','e-Stamp Services','Document Verification','Printing & Scanning',
  'Photocopy','Photo & Design','Lamination','Typing & Translation','PDF Services',
  'Computer Services','Email & DigiLocker','CSC Services',
  'Police Verification','Character Certificate','Legal Document Assistance','Affidavit/Notary Assistance',
  'Property/Revenue Services','Land Record/Khasra-Khatauni','Land Map/Naksha','Mutation Application',
  'Vehicle Services','RC Download/Print','Vehicle Insurance','E-Challan Check','PUC Certificate',
  'Health Services','Hospital Appointment','Lab Report Download','Health Insurance Assistance',
  'Utility Services','Electricity New Connection','Electricity Name Correction','LPG Connection Assistance',
  'Railway/Travel Assistance','Flight Check-in Assistance','Hotel Booking Assistance',
  'Digital Marketing','Poster/Banner Design','Visiting Card Design','Logo Design','Social Media Post',
  'Computer Repair Assistance','Software Installation Assistance','Data Entry','Online Payment QR',
  'Other'
];
const GST_RATES = [0,5,12,18,28];

/* ---- multi-service item editor (used inside the service modal) ---- */
let svcItems = [];
let svcItemSeq = 0;
function makeItemUid(){ svcItemSeq += 1; return svcItemSeq; }
function blankServiceItem(){ return { uid: makeItemUid(), category:'', name:'', appno:'', qty:1, rate:0, serviceCharge:0, gstRate:0 }; }
function isEmptyServiceItem(it){ return !String(it?.category||'').trim() && !String(it?.name||'').trim() && !String(it?.appno||'').trim() && Number(it?.rate||0)===0 && Number(it?.serviceCharge||0)===0; }
function escAttr(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;'); }
function isCashService(it){ return ['Cash Withdrawal','Cash Deposit'].includes(String(it?.category||'')); }
function itemTaxable(it){ return isCashService(it) ? round2(Number(it.rate||0)) : round2(Number(it.qty||0) * Number(it.rate||0)); }
function itemGst(it){ const base=isCashService(it)?Number(it.serviceCharge||0):itemTaxable(it); return round2(base * Number(it.gstRate||0) / 100); }
function itemLineTotal(it){ return round2(itemTaxable(it) + (isCashService(it)?Number(it.serviceCharge||0):0) + itemGst(it)); }

function renderServiceItemsEditor(){
  const body = document.getElementById('sf-items-body');
  const cashOnly = svcItems.length>0 && svcItems.every(isCashService);
  const head = document.getElementById('sf-items-head');
  if(head) head.innerHTML = `<th style="width:34px;">#</th><th style="min-width:190px;">Category *</th>${cashOnly?'': '<th style="min-width:210px;">Service *</th><th style="min-width:120px;">App. No.</th><th style="width:86px;">Qty</th>'}<th style="width:150px;">${cashOnly ? (svcItems.length===1 && svcItems[0].category==='Cash Withdrawal' ? 'Withdrawal Amount (₹)' : svcItems.length===1 && svcItems[0].category==='Cash Deposit' ? 'Deposit Amount (₹)' : 'Withdrawal/Deposit Amount (₹)') : 'Rate / Withdrawal/Deposit Amount (₹)'}</th><th style="width:125px;">Service Charge (₹)</th><th style="width:88px;">GST %</th><th style="width:120px;">Amount (₹)</th><th style="width:34px;"></th>`;
  body.innerHTML = svcItems.map((it,idx)=>`
    <tr data-uid="${it.uid}">
      <td class="mono" style="text-align:center;">${idx+1}</td>
      <td>
        <select aria-label="Service category" data-service-field="category">
          <option value="" ${!it.category?'selected':''} disabled>Select category</option>
          ${CATEGORY_LIST.map(c=>`<option value="${escAttr(c)}" ${c===it.category?'selected':''}>${c}</option>`).join('')}
          ${(it.category && !CATEGORY_LIST.includes(it.category)) ? `<option value="${escAttr(it.category)}" selected>${escAttr(it.category)}</option>` : ''}
        </select>
      </td>
      ${isCashService(it) ? (cashOnly ? '' : '<td class="muted">—</td><td class="muted">—</td><td class="muted">—</td>') : `<td><input value="${escAttr(it.name)}" list="service-name-suggestions" placeholder="Select or type service" autocomplete="off" data-service-field="name"></td>
      <td><input value="${escAttr(it.appno)}" placeholder="Application no." autocomplete="off" aria-label="Application number" data-service-field="appno"></td>
      <td><input class="qty-input" type="number" min="1" step="1" value="${it.qty||1}" aria-label="Quantity" data-service-amount-field="qty"></td>`}
      <td><input type="number" min="0" step="0.01" value="${it.rate}" aria-label="${isCashService(it) ? (it.category==='Cash Withdrawal'?'Withdrawal Amount':'Deposit Amount') : 'Rate'}" data-service-amount-field="rate"></td>
      <td>${isCashService(it) ? `<input type="number" min="0" step="0.01" value="${Number(it.serviceCharge)||0}" aria-label="Service Charge" data-service-amount-field="serviceCharge">` : '<span class="muted">—</span>'}</td>
      <td>
        <select aria-label="GST rate" data-service-amount-field="gstRate">
          ${GST_RATES.map(r=>`<option value="${r}" ${Number(it.gstRate)===r?'selected':''}>${r}%</option>`).join('')}
        </select>
      </td>
      <td class="mono" style="text-align:right;font-weight:600;" id="sf-item-amt-${it.uid}">${fmtMoney(itemLineTotal(it))}</td>
      <td><button type="button" class="action-icon danger" title="Remove this line" data-remove-service="${it.uid}">✕</button></td>
    </tr>
  `).join('');
  updateInvoiceSummary();
  updatePaymentDuePreview();
}
function installServiceEntryHandlers(){
  if(window.__DE_SERVICE_ENTRY_HANDLERS_INSTALLED) return;
  const body=document.getElementById('sf-items-body');
  if(!body) return;
  window.__DE_SERVICE_ENTRY_HANDLERS_INSTALLED=true;

  body.addEventListener('input', (event)=>{
    const el=event.target;
    const row=el.closest('tr[data-uid]');
    if(!row) return;
    const uid=Number(row.dataset.uid);
    if(el.dataset.serviceField){
      updateServiceItemField(uid, el.dataset.serviceField, el.value);
    } else if(el.dataset.serviceAmountField){
      updateServiceItemAmount(uid, el.dataset.serviceAmountField, el.value);
    }
  });
  body.addEventListener('change', (event)=>{
    const el=event.target;
    const row=el.closest('tr[data-uid]');
    if(!row) return;
    const uid=Number(row.dataset.uid);
    if(el.dataset.serviceField){
      updateServiceItemField(uid, el.dataset.serviceField, el.value);
    } else if(el.dataset.serviceAmountField){
      updateServiceItemAmount(uid, el.dataset.serviceAmountField, el.value);
    }
  });
  body.addEventListener('click', (event)=>{
    const btn=event.target.closest('[data-remove-service]');
    if(btn){
      event.preventDefault();
      removeServiceItemRow(Number(btn.dataset.removeService));
    }
  });

  const quickStrip=document.querySelector('.quick-service-inline');
  if(quickStrip && !quickStrip.dataset.bound){
    quickStrip.dataset.bound='1';
    quickStrip.addEventListener('click',(event)=>{
      const btn=event.target.closest('[data-quick-service]');
      if(!btn) return;
      event.preventDefault();
      addQuickServiceTemplate(btn.dataset.quickService);
    });
  }

  const discount=document.getElementById('sf-discount');
  if(discount && !discount.dataset.summaryBound){
    discount.dataset.summaryBound='1';
    discount.addEventListener('input', updateInvoiceSummary);
    discount.addEventListener('change', updateInvoiceSummary);
  }
  const discountType=document.getElementById('sf-discount-type');
  if(discountType && !discountType.dataset.summaryBound){
    discountType.dataset.summaryBound='1';
    discountType.addEventListener('input', updateInvoiceSummary);
    discountType.addEventListener('change', updateInvoiceSummary);
  }
  const addRow=document.getElementById('add-service-row-btn');
  if(addRow && !addRow.dataset.bound){
    addRow.dataset.bound='1';
    addRow.addEventListener('click', addServiceItemRow);
  }
  const paid=document.getElementById('sf-paid');
  if(paid && !paid.dataset.dueBound){
    paid.dataset.dueBound='1';
    paid.addEventListener('input', updatePaymentDuePreview);
    paid.addEventListener('change', updatePaymentDuePreview);
  }
}
function addServiceItemRow(){
  svcItems.push(blankServiceItem());
  renderServiceItemsEditor();
}
function removeServiceItemRow(uidVal){
  if(svcItems.length<=1){ showToast('An invoice needs at least one service line', 'err'); return; }
  svcItems = svcItems.filter(it=>it.uid!==uidVal);
  renderServiceItemsEditor();
}
function updateServiceItemField(uidVal, field, value){
  const it = svcItems.find(i=>i.uid===uidVal); if(!it) return;
  it[field] = value;
  if(field==='category'){ renderServiceItemsEditor(); return; }
  // Smart service matching: when the user selects/types a known service,
  // fill missing category/rate/GST automatically. Explicit user values are
  // never overwritten once they have been entered.
  if(field==='name'){
    const match = findQuickServiceTemplate(value);
    if(match){
      if(!String(it.category||'').trim()) it.category = match.category;
      if(Number(it.rate||0)<=0) it.rate = Number(match.rate)||0;
      if(Number(it.gstRate||0)===0) it.gstRate = Number(match.gstRate)||0;
      const row = document.querySelector(`tr[data-uid=\"${uidVal}\"]`);
      if(row){
        const cat=row.querySelector('select[aria-label=\"Service category\"]');
        const rate=row.querySelector('input[aria-label=\"Rate\"]');
        const gst=row.querySelector('select[aria-label=\"GST rate\"]');
        if(cat) cat.value=it.category;
        if(rate) rate.value=it.rate;
        if(gst) gst.value=String(it.gstRate);
      }
    } else if(String(value||'').trim() && !String(it.category||'').trim()){
      // Any user-entered custom service gets a valid fallback category.
      // This prevents the UI from reaching save with an impossible blank category.
      it.category='Other';
      const row=document.querySelector(`tr[data-uid="${uidVal}"]`);
      const cat=row?.querySelector('select[aria-label="Service category"]');
      if(cat) cat.value='Other';
    }
  }
  updateInvoiceSummary();
  updatePaymentDuePreview();
}
function updateServiceItemAmount(uidVal, field, value){
  const it = svcItems.find(i=>i.uid===uidVal); if(!it) return;
  it[field] = Number(value) || 0;
  const cell = document.getElementById('sf-item-amt-'+uidVal);
  if(cell) cell.textContent = fmtMoney(itemLineTotal(it));
  updateInvoiceSummary();
  updatePaymentDuePreview();
}
function computeDiscount(subtotal, discountVal, discountType){
  const v = Number(discountVal)||0;
  if(v<=0) return 0;
  const amt = discountType==='flat' ? v : subtotal * v / 100;
  return round2(Math.min(amt, subtotal)); // never let discount exceed the bill
}
function updateInvoiceSummary(){
  const taxable = round2(svcItems.reduce((a,it)=>a+itemTaxable(it), 0));
  const serviceChargeTotal = round2(svcItems.reduce((a,it)=>a+(isCashService(it)?Number(it.serviceCharge||0):0), 0));
  const gst = document.getElementById('sf-include-gst')?.checked ? round2(svcItems.reduce((a,it)=>a+itemGst(it), 0)) : 0;
  const preDiscount = round2(taxable + serviceChargeTotal + gst);
  const discountVal = val('sf-discount');
  const discountType = val('sf-discount-type');
  const discount = computeDiscount(preDiscount, discountVal, discountType);
  const grand = round2(Math.max(0, preDiscount - discount));
  const el = document.getElementById('sf-summary'); if(!el) return;
  el.innerHTML = `
    <div class="invoice-summary-row"><span>Taxable amount</span><span>${fmtMoney(taxable)}</span></div>
    ${serviceChargeTotal>0 ? `<div class="invoice-summary-row"><span>Service Charge</span><span>${fmtMoney(serviceChargeTotal)}</span></div>` : ''}
    ${gst>0 ? `<div class="invoice-summary-row"><span>CGST</span><span>${fmtMoney(gst/2)}</span></div>
    <div class="invoice-summary-row"><span>SGST</span><span>${fmtMoney(gst/2)}</span></div>` : ''}
    ${discount>0 ? `<div class="invoice-summary-row" style="color:var(--success);"><span>Discount${discountType==='pct'?' ('+Number(discountVal)+'%)':''}</span><span>− ${fmtMoney(discount)}</span></div>` : ''}
    <div class="invoice-summary-row total"><span>Grand total</span><span>${fmtMoney(grand)}</span></div>
  `;
  // BUGFIX: discount / discount-type inputs only called updateInvoiceSummary(),
  // never updatePaymentDuePreview() — so after changing the discount, the
  // "Grand total" line refreshed but the "Due" preview and the auto
  // Paid/Pending/Partial payment-status kept showing stale, pre-discount
  // numbers until some unrelated field (qty/rate/paid) was touched.
  updatePaymentDuePreview();
}

/* summary label used everywhere a single "category" column is shown for a
   (possibly multi-service) invoice */
function serviceLabel(s){
  const items = (s.items && s.items.length) ? s.items : [{category:s.category||'Other', name:s.name||''}];
  if(items.length===1) return items[0].category + (items[0].name ? ' — '+items[0].name : '');
  return `${items[0].category} +${items.length-1} more`;
}
function serviceItems(s){
  return (s.items && s.items.length) ? s.items : [{category:s.category||'Other', name:s.name||'', appno:s.appno||'', qty:1, rate:Number(s.amount||0), gstRate:0, taxable:Number(s.amount||0), gst:0, amount:Number(s.amount||0)}];
}

function populateCustomerSelect(){
  const sel = document.getElementById('sf-customer');
  sel.innerHTML = '<option value="">Select customer…</option>' + CUSTOMERS.map(c=>`<option value="${escAttr(c.id)}">${esc(c.name)} — ${esc(c.mobile)} (${esc(c.id)})</option>`).join('');
}
function onServiceCustomerChange(){}
function lockIssuedReceiptForm(locked){
  const modal=document.getElementById('service-modal');
  if(!modal) return;
  modal.classList.toggle('issued-receipt-mode',!!locked);
  modal.querySelectorAll('input,select,textarea,button').forEach(el=>{
    if(el.classList.contains('modal-close') || el.textContent?.trim()==='Cancel') return;
    if(el.id==='sf-paystatus' || el.id==='sf-workstatus' || el.classList.contains('btn-primary')){
      el.disabled=false;
      return;
    }
    el.disabled=!!locked;
  });
  const title=document.getElementById('svc-modal-title');
  if(title) title.textContent=locked ? 'Issued receipt — status update only' : 'Edit service entry';
  const primary=modal.querySelector('.modal-foot .btn-primary');
  if(primary) primary.textContent=locked ? 'Save status changes' : 'Save & generate GST invoice';
}

function openServiceModal(existing){
  // BUGFIX: installServiceEntryHandlers() was defined but never called anywhere,
  // so the delegated input/change/click listeners for the service-item rows
  // (category, name, qty, rate, GST%), the "+ Add another service" button and
  // the Quick Add chips were never actually attached to the DOM. In practice
  // this meant typing a quantity/rate/GST value never updated svcItems (the
  // save would silently use the original default values), the Grand Total
  // never recalculated live, and the Quick Add chips / add-row button did
  // nothing at all — despite the V44 release notes claiming this was fixed.
  installServiceEntryHandlers();
  populateCustomerSelect();
  document.getElementById('svc-modal-title').textContent = existing ? 'Edit service entry' : 'New service entry';
  document.getElementById('sf-id').value = existing ? existing.id : '';
  document.getElementById('sf-customer').value = existing ? existing.customerId : '';
  document.getElementById('sf-date').value = existing ? existing.date : todayStr();
  document.getElementById('sf-expected').value = existing ? existing.expected : '';
  document.getElementById('sf-followup').value = existing ? (existing.followupDate||'') : '';
  document.getElementById('sf-paymode').value = existing ? existing.paymode : 'Cash';
  document.getElementById('sf-paystatus').value = existing ? existing.paystatus : 'Paid';
  document.getElementById('sf-workstatus').value = existing ? existing.workstatus : 'Pending';
  document.getElementById('sf-operator').value = existing ? existing.operator : 'Staff';
  document.getElementById('sf-notes').value = existing ? existing.notes : '';
  document.getElementById('sf-discount').value = existing && existing.discountVal ? existing.discountVal : 0;
  document.getElementById('sf-discount-type').value = existing && existing.discountType ? existing.discountType : 'pct';
  document.getElementById('sf-paid').value = existing ? Number(existing.paidAmount||0) : 0;
  const payStatusEl=document.getElementById('sf-paystatus'); if(payStatusEl) delete payStatusEl.dataset.manual;

  svcItemSeq = 0;
  if(existing && existing.items && existing.items.length){
    svcItems = existing.items.map(it=>({
      category: it.category || CATEGORY_LIST[0], name: it.name || '', appno: it.appno || '',
      qty: Number(it.qty)||1, rate: Number(it.rate)||0, serviceCharge: Number(it.serviceCharge)||0, gstRate: Number(it.gstRate)||0, uid: makeItemUid()
    }));
  } else if(existing){
    // legacy single-service entry — load it into the item editor so it can be edited/extended
    svcItems = [{ category: existing.category||CATEGORY_LIST[0], name: existing.name||'', appno: existing.appno||'', qty:1, rate: Number(existing.amount||0), gstRate:0, uid: makeItemUid() }];
  } else {
    svcItems = [blankServiceItem()];
  }
  renderServiceItemsEditor();
  lockIssuedReceiptForm(!!existing?.receiptNo);
  openModalEl('service-modal');
}
async function saveService(){
  await withSaveGuard('#service-modal .btn-primary', async ()=>{
  const id = document.getElementById('sf-id').value;
  const existingRecord = id ? SERVICES.find(s=>s.id===id) : null;

  // Once an invoice has a receipt number, its financial identity is frozen.
  // Re-editing the service must not regenerate or alter invoice details; only
  // the operational service status and payment status are mutable.
  if(existingRecord?.receiptNo){
    const workstatus=document.getElementById('sf-workstatus').value || existingRecord.workstatus || 'Pending';
    const paystatus=document.getElementById('sf-paystatus').value || existingRecord.paystatus || 'Pending';
    if(!['Pending','Processing','Completed'].includes(workstatus) || !['Paid','Pending','Partial'].includes(paystatus)){
      showToast('Invalid receipt status.', 'err'); return;
    }
    if(String(existingRecord.workstatus||'Pending')===workstatus && String(existingRecord.paystatus||'Pending')===paystatus){
      showToast('No status changes to save.', 'ok'); return;
    }
    existingRecord.workstatus=workstatus;
    existingRecord.paystatus=paystatus;
    existingRecord.updatedAt=Date.now();
    existingRecord.updatedBy=cloudActorId();
    existingRecord.revision=Math.max(1,Number(existingRecord.revision)||0)+1;
    existingRecord.operationId=newOperationId();
    await sset(KEY.SERVICES,SERVICES);
    rebuildIndexes();
    markCloudSyncDirty('services');
    try{ await publishPublicReceiptStatus(existingRecord); }catch(e){ console.warn('Live QR status update failed:',e); }
    closeModal('service-modal');
    renderServices(); renderDashboard();
    await openReceipt(existingRecord.id);
    showToast('Receipt status updated.', 'ok');
    return;
  }

  const customerId = document.getElementById('sf-customer').value;
  if(!customerId){ showToast('Please select a customer', 'err'); return; }
  if(!svcItems.length){ showToast('Add at least one service to this invoice', 'err'); return; }
  // Ignore untouched blank rows and normalize known service names before validation.
  svcItems = svcItems.filter(it=>!isEmptyServiceItem(it));
  svcItems.forEach(it=>{
    const match=findQuickServiceTemplate(it.name);
    if(match){
      if(!String(it.category||'').trim()) it.category=match.category;
      if(Number(it.rate||0)<=0) it.rate=Number(match.rate)||0;
      if(Number(it.gstRate||0)===0) it.gstRate=Number(match.gstRate)||0;
    } else if(String(it.name||'').trim() && !String(it.category||'').trim()){
      it.category='Other';
    }
  });
  if(!svcItems.length){ showToast('Add at least one service', 'err'); renderServiceItemsEditor(); return; }
  updatePaymentDuePreview();
  const invalidLine = svcItems.findIndex(it=>!String(it.category||'').trim() || (!isCashService(it) && !String(it.name||'').trim()) || (isCashService(it) ? Number(it.serviceCharge)<=0 : Number(it.rate)<=0) || (isCashService(it) && Number(it.rate)<=0));
  if(invalidLine !== -1){
    const lineNo = invalidLine + 1;
    const it = svcItems[invalidLine];
    if(!String(it.category||'').trim()){ showToast(`Service line ${lineNo}: select a category`, 'err'); return; }
    if(!isCashService(it) && !String(it.name||'').trim()){ showToast(`Service line ${lineNo}: enter a service name`, 'err'); return; }
    if(isCashService(it) && Number(it.serviceCharge)<=0){ showToast(`Service line ${lineNo}: service charge must be greater than ₹0`, 'err'); return; }
    showToast(`Service line ${lineNo}: amount must be greater than ₹0`, 'err');
    return;
  }
  // BUGFIX: discount input had min="0" only as a soft UI hint — a manually
  // typed negative value (or a discount % over 100) still passed through
  // and would inflate the bill instead of reducing it.
  const discountValCheck = Number(val('sf-discount'))||0;
  if(discountValCheck < 0){ showToast('Discount cannot be negative', 'err'); return; }
  if(val('sf-discount-type')==='pct' && discountValCheck > 100){ showToast('Discount percentage cannot be more than 100%', 'err'); return; }
  // BUGFIX: no check that the expected completion date isn't before the
  // service/entry date — easy typo that silently created an already-overdue
  // job on the day it was booked.
  const svcDate = val('sf-date') || todayStr();
  const expDate = val('sf-expected');
  if(expDate && expDate < svcDate){ showToast('Expected completion date cannot be before the service date', 'err'); return; }

  const cleanItems = svcItems.map(it=>{
    const taxable = itemTaxable(it), gst = document.getElementById('sf-include-gst')?.checked ? itemGst(it) : 0;
    return { category: it.category, name: it.name, appno: it.appno, qty: isCashService(it)?1:(Number(it.qty)||1), rate: Number(it.rate)||0, serviceCharge: isCashService(it)?(Number(it.serviceCharge)||0):0, gstRate: Number(it.gstRate)||0, taxable, gst, amount: taxable+(isCashService(it)?Number(it.serviceCharge||0):0)+gst };
  });
  const taxable = round2(cleanItems.reduce((a,it)=>a+it.taxable, 0));
  const serviceChargeTotal = round2(cleanItems.reduce((a,it)=>a+Number(it.serviceCharge||0), 0));
  const gst = round2(cleanItems.reduce((a,it)=>a+it.gst, 0));
  const discountVal = Number(val('sf-discount'))||0;
  const discountType = val('sf-discount-type') || 'pct';
  const discount = computeDiscount(taxable+serviceChargeTotal+gst, discountVal, discountType);
  const amount = round2(taxable + serviceChargeTotal + gst - discount);
  const paidAmount = Math.min(amount, Math.max(0, Number(val('sf-paid'))||0));
  const dueAmount = round2(amount - paidAmount);

  const data = {
    id: id || nextServiceId(),
    customerId,
    items: cleanItems,
    category: cleanItems[0].category, // kept for backward compatibility with older reports/exports
    name: cleanItems.length>1 ? `${cleanItems.length} services` : cleanItems[0].name,
    appno: cleanItems.length===1 ? cleanItems[0].appno : '',
    taxable, gst, includeGst: !!document.getElementById('sf-include-gst')?.checked, discountVal, discountType, discount, amount,
    date: val('sf-date') || todayStr(),
    expected: val('sf-expected'), paymode: val('sf-paymode'), paystatus: val('sf-paystatus'),
    workstatus: val('sf-workstatus'), operator: val('sf-operator') || 'Staff', notes: val('sf-notes'),
    followupDate: val('sf-followup'), followupNote: val('sf-followup-note'),
    paidAmount, dueAmount,
    createdAt: id ? (SERVICES.find(s=>s.id===id)||{}).createdAt || Date.now() : Date.now(),
    receiptCreatedAt: id ? (SERVICES.find(s=>s.id===id)||{}).receiptCreatedAt || (SERVICES.find(s=>s.id===id)||{}).createdAt || Date.now() : Date.now(),
    updatedAt: Date.now(), updatedBy: cloudActorId(),
    revision: Number((id && SERVICES.find(s=>s.id===id)?.revision)||0) + 1,
    operationId: newOperationId(), deviceId: DEVICE_ID,
    receiptNo: id ? (SERVICES.find(s=>s.id===id)||{}).receiptNo : null,
  };
  let isNew = false;
  if(id){
    const idx = SERVICES.findIndex(s=>s.id===id);
    SERVICES[idx] = data;
  } else {
    isNew = true;
    SERVICES.push(data);
  }
  if(isNew && !data.receiptNo){ data.receiptNo = await allocateReceiptNo(); }
  await sset(KEY.SERVICES, SERVICES);
  try{ await publishPublicReceiptStatus(data); }catch(e){ console.warn('Live QR status update after save failed:', e); }
  rebuildIndexes();
  closeModal('service-modal');
  renderServices(); renderDashboard();
  showToast('Service entry saved', 'ok');
  openReceipt(data.id);
  });
}
function duplicateService(id){
  const source = getService(id);
  if(!source){ showToast('Service entry not found', 'err'); return; }
  const copy = JSON.parse(JSON.stringify(source));
  copy.id = '';
  copy.receiptNo = null;
  copy.date = todayStr();
  copy.expected = '';
  copy.paystatus = 'Pending';
  copy.workstatus = 'Pending';
  copy.notes = copy.notes ? `${copy.notes} (Duplicated from ${source.id})` : `Duplicated from ${source.id}`;
  openServiceModal(copy);
  showToast('Service copied into a new draft invoice', 'ok');
}
function deleteService(id){
  if(!confirm('Delete this service entry?')) return;
  SERVICES = SERVICES.filter(s=>s.id!==id);
  if(window.__DE_APP_STATE) window.__DE_APP_STATE.services = SERVICES;
  sset(KEY.SERVICES, SERVICES);
  rebuildIndexes();
  renderServices(); renderDashboard();
  showToast('Service entry deleted', 'ok');
}
function renderServices(page){
  svcPage = page || 1;
  const q = (document.getElementById('svc-search').value||'').toLowerCase();
  const fStatus = document.getElementById('svc-filter-status').value;
  const fPay = document.getElementById('svc-filter-payment').value;
  const filtered = SERVICES.filter(s=>{
    const cust = getCustomer(s.customerId);
    if(fStatus && s.workstatus!==fStatus) return false;
    if(fPay && s.paystatus!==fPay) return false;
    if(!q) return true;
    const itemFields = serviceItems(s).flatMap(it=>[it.category, it.name, it.appno]);
    return [s.id, s.appno, s.receiptNo, cust?cust.name:'', cust?cust.mobile:'', ...itemFields].some(f=>(f||'').toLowerCase().includes(q));
  }).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0));
  const total = filtered.length;
  const start = (svcPage-1)*PAGE_SIZE;
  const rows = filtered.slice(start, start+PAGE_SIZE);
  document.getElementById('svc-pagination').innerHTML = paginationHTML(total, svcPage, PAGE_SIZE, 'renderServices');
  document.getElementById('svc-table').innerHTML = rows.length ? rows.map(s=>{
    const cust = getCustomer(s.customerId);
    return `<tr>
      <td class="mono">${s.id}</td>
      <td>${esc(cust?cust.name:'—')}</td>
      <td>${esc(serviceLabel(s))}</td>
      <td>${fmtMoney(s.amount)}</td>
      <td>${statusPill(s.paystatus)}</td>
      <td>${statusPill(s.workstatus)}</td>
      <td>${fmtDate(s.date)}</td>
      <td>
        <button class="action-icon" title="Receipt" onclick="openReceipt('${escAttr(s.id)}')">🧾</button>
        <button class="action-icon" title="Duplicate as new invoice" onclick="duplicateService('${escAttr(s.id)}')">⧉</button>
        <button class="action-icon" title="Edit" onclick="openServiceModal(SERVICES.find(x=>x.id==='${escAttr(s.id)}'))">✎</button>
        <button class="action-icon danger" title="Delete" onclick="deleteService('${escAttr(s.id)}')">🗑</button>
      </td>
    </tr>`;
  }).join('') : `<tr><td colspan="8" class="empty-row">No service entries yet. Click "New service entry" to record one.</td></tr>`;
}

/* =========================================================
   LIVE RECEIPT QR STATUS
   Public verification contains no customer-sensitive information. A stable
   token is derived from the signed-in UID + service ID, while the live status
   itself is stored in a public-read Firestore verification document.
========================================================= */
async function publicReceiptToken(uid, serviceId){
  if(!uid || !serviceId || !window.crypto?.subtle) return '';
  const bytes=new TextEncoder().encode(`digital-empire-receipt:${uid}:${serviceId}`);
  const digest=await crypto.subtle.digest('SHA-256',bytes);
  return Array.from(new Uint8Array(digest)).map(b=>b.toString(16).padStart(2,'0')).join('');
}
function asDateMs(value){
  try{
    if(!value) return 0;
    const d=typeof value?.toDate==='function' ? value.toDate() : new Date(value);
    const ms=d.getTime();
    return Number.isFinite(ms) ? ms : 0;
  }catch{return 0;}
}
async function publishPublicReceiptStatus(service, options={}){
  if(!_fb?.db || !_fb?.auth?.currentUser || !service?.id) return false;
  const uid=_fb.auth.currentUser.uid;
  const token=await publicReceiptToken(uid,service.id);
  if(!token) return false;
  const ref=_fb.mod.doc(_fb.db,'publicReceiptStatus',uid,'receipts',token);

  const status=String(service.workstatus||'Pending');
  const paymentStatus=String(service.paystatus||'Pending');
  const receiptNo=String(service.receiptNo||'');
  const serviceName=String(serviceLabel(service)||'Service');
  const date=String(service.date||'');

  // Read the public projection first. The public record is the source used by
  // the QR page, so Completed must be detected from that record as well as the
  // local service. This prevents an old qrCompletedAt value from being reused
  // after a receipt moves through Processing -> Completed again.
  const existing=await _fb.mod.getDoc(ref);
  const old=existing.exists() ? (existing.data()||{}) : {};
  const oldStatus=String(old.status||'');
  const oldCompletedAt=asDateMs(old.qrCompletedAt);

  let completedAtMs=0;
  if(status==='Completed'){
    // First transition into Completed starts a fresh 48-hour window.
    completedAtMs = oldStatus==='Completed' && oldCompletedAt
      ? oldCompletedAt
      : Date.now();
    service.qrCompletedAt=completedAtMs;
    service.qrExpiresAt=completedAtMs+(48*60*60*1000);
    try{ await sset(KEY.SERVICES,SERVICES); }catch{}
  }

  const payload={
    receiptNo,
    service:serviceName,
    date,
    status,
    paymentStatus,
    ...(status==='Completed'
      ? {qrCompletedAt:new Date(completedAtMs),qrExpiresAt:new Date(completedAtMs+(48*60*60*1000))}
      : {}),
    updatedAt:_fb.mod.serverTimestamp()
  };

  // Always write the current status to the public QR projection. Using a
  // single merge write avoids the old update/no-op path and guarantees that
  // Pending -> Processing -> Completed is reflected by the QR listener.
  await _fb.mod.setDoc(ref,payload,{merge:true});
  return true;
}

/* =========================================================
   RECEIPT
========================================================= */
async function openReceipt(serviceId, isDuplicate){
  const s = getService(serviceId); if(!s) return;
  currentReceiptService = s;
  const cust = getCustomer(s.customerId) || {};
  // BUGFIX: legacy/migrated service entries have no saved receiptNo. Previously
  // this line called nextReceiptNo() just to *display* a number without ever
  // saving it or advancing RECEIPT_SEQ — so opening the same old receipt twice
  // (or two different old receipts back to back) could show duplicate or
  // shifting invoice numbers, which is unacceptable for a GST invoice. Now we
  // generate it once, persist it on the record, and advance the counter so
  // every invoice number stays unique and stable from then on.
  // Receipt number is an identity, not a display-time value. Never allocate
  // a new number merely because the receipt button was clicked. The stable
  // per-service map also protects legacy records while cloud sync catches up.
  const stableReceiptNo = await getStableReceiptNo(s);
  let receiptIdentityChanged=false;
  if(s.receiptNo !== stableReceiptNo){
    s.receiptNo = stableReceiptNo;
    receiptIdentityChanged=true;
  }
  if(!Number(s.receiptCreatedAt)){
    s.receiptCreatedAt = Number(s.createdAt) || Date.now();
    receiptIdentityChanged=true;
  }
  if(receiptIdentityChanged) await sset(KEY.SERVICES,SERVICES);
  const receiptNo = stableReceiptNo;
  // Receipt date/time is the original service creation time, never the time
  // the preview is opened. This keeps the printed invoice immutable across
  // every open, refresh and reprint.
  const receiptCreatedAt = Number(s.receiptCreatedAt || s.createdAt) || 0;
  const receiptDateTime = receiptCreatedAt ? new Date(receiptCreatedAt) : new Date(`${s.date||todayStr()}T00:00:00`);
  // LIVE QR: the QR contains a stable public verification reference. The actual
  // status is stored in Firestore and the verification page listens in realtime,
  // so an already-printed QR reflects later Pending/Processing/Completed changes.
  let verifyToken = '';
  try{ verifyToken = await publicReceiptToken((_fb?.auth?.currentUser?.uid)||'', s.id); }
  catch(e){ console.warn('Live QR token generation failed:', e); }
  if(verifyToken && _fb?.db && _fb?.auth?.currentUser){
    try{ await publishPublicReceiptStatus(s); }
    catch(e){ console.warn('Live QR status publish failed:', e); }
  }
  const uid = (_fb?.auth?.currentUser?.uid)||'';
  const verifyUrl = verifyToken && uid
    ? `${window.location.origin}${import.meta.env.BASE_URL}receipt-verify.html?uid=${encodeURIComponent(uid)}&token=${encodeURIComponent(verifyToken)}`
    : `${window.location.origin}${import.meta.env.BASE_URL}receipt-verify.html`;
  const qrSrc = `https://api.qrserver.com/v1/create-qr-code/?size=110x110&margin=4&data=${encodeURIComponent(verifyUrl)}`;
  // Payment QR encodes the exact receipt grand total in a UPI intent.
  // It is intentionally separate from the public receipt-verification QR.
  const receiptItemsForPayment = serviceItems(s);
  // Cash Withdrawal/Deposit principal must never be included in the payment QR.
  // Include only their service charges, plus the totals of any non-cash services.
  const paymentAmount = round2(receiptItemsForPayment.reduce((sum,it)=>{
    if(isCashService(it)) return sum + Number(it.serviceCharge||0);
    const otherServiceTotal = it.amount!=null
      ? Number(it.amount||0)
      : Number(it.taxable!=null ? it.taxable : (it.qty||1)*(it.rate||0)) + Number(it.gst||0);
    return sum + otherServiceTotal;
  },0));
  const paymentUpiId = String(BIZ.upiId||'').trim();
  const paymentUri = paymentUpiId && Number.isFinite(paymentAmount) && paymentAmount > 0
    ? `upi://pay?pa=${encodeURIComponent(paymentUpiId)}&pn=${encodeURIComponent(BIZ.name||'Digital Empire Service Center')}&am=${paymentAmount.toFixed(2)}&cu=INR&tn=${encodeURIComponent('Receipt '+receiptNo)}`
    : '';
  const paymentQrSrc = paymentUri
    ? `https://api.qrserver.com/v1/create-qr-code/?size=110x110&margin=4&data=${encodeURIComponent(paymentUri)}`
    : '';

  const items = serviceItems(s);
  const receiptCashOnly = items.length>0 && items.every(isCashService);
  const taxable = receiptCashOnly
    ? round2(items.reduce((sum,it)=>sum+Number(it.rate||0),0))
    : (s.taxable != null ? s.taxable : items.reduce((a,it)=>a+(it.taxable!=null?it.taxable:(it.qty||1)*(it.rate||0)),0));
  const receiptServiceChargeTotal = items.reduce((sum,it)=>sum+(isCashService(it)?Number(it.serviceCharge||0):0),0);
  const gstTotal = s.includeGst ? (s.gst != null ? s.gst : items.reduce((a,it)=>a+(it.gst||0),0)) : 0;
  const grand = s.amount;
  const cgst = gstTotal/2, sgst = gstTotal/2;

  const itemsRows = items.map((it,i)=>`
    <tr>
      <td class="mono" style="text-align:center;">${i+1}</td>
      <td>${esc(it.category)}${!receiptCashOnly && it.name ? `<br><span class="muted">${esc(it.name)}</span>` : ''}${!receiptCashOnly && it.appno ? `<br><span class="muted">App No: ${esc(it.appno)}</span>` : ''}</td>
      ${receiptCashOnly ? `<td class="mono" style="text-align:right;">${fmtMoney(it.rate)}</td><td class="mono" style="text-align:right;">${fmtMoney(it.serviceCharge||0)}</td>` : `<td class="mono" style="text-align:center;">${it.qty||1}</td><td class="mono" style="text-align:right;">${fmtMoney(it.rate)}</td><td class="mono" style="text-align:right;">${fmtMoney(it.taxable!=null?it.taxable:(it.qty||1)*(it.rate||0))}</td>`}
      <td class="mono" style="text-align:center;">${it.gstRate||0}%</td>
      <td class="mono" style="text-align:right;">${fmtMoney(it.gst||0)}</td>
      <td class="mono" style="text-align:right;font-weight:600;">${fmtMoney(it.amount!=null?it.amount:it.rate)}</td>
    </tr>
  `).join('');

  document.getElementById('receipt-content').innerHTML = `
    ${isDuplicate ? `<div class="receipt-dup">DUPLICATE</div>` : ''}
    <div class="receipt-watermark">DIGITAL EMPIRE<br>SERVICE CENTER</div>
    <div class="receipt-head">
      <div class="receipt-brand-left">
        <img class="receipt-header-img" src="${LOGO_SRC}" alt="${escAttr(BIZ.name)}">
      </div>
      <div class="receipt-brand-right">
        <div class="receipt-address">${esc(BIZ.address || 'Address not set')}</div>
        ${BIZ.mobile ? `<div class="receipt-phone">Phone: <b>${esc(BIZ.mobile)}</b></div>` : ''}
      </div>
    </div>
    <div class="inv-title">${gstTotal>0 || BIZ.gstin ? 'TAX INVOICE' : 'RECEIPT / INVOICE'}</div>
    <div class="inv-bizline">${BIZ.gstin ? `GSTIN: <b>${esc(BIZ.gstin)}</b>` : ''}</div>
    <div class="receipt-meta">
      <span>Invoice No.<br><b>${receiptNo}</b></span>
      <span style="text-align:right;">Date &amp; time<br><b>${receiptDateTime.toLocaleDateString('en-IN')} ${receiptDateTime.toLocaleTimeString('en-IN',{hour:'2-digit',minute:'2-digit'})}</b></span>
    </div>
    <table class="receipt-table">
      ${BIZ.gstin ? `<tr><td class="k">Our GSTIN</td><td class="v">${esc(BIZ.gstin)}</td></tr>` : ''}
      <tr><td class="k">Bill to</td><td class="v">${esc(cust.name)||'—'}</td></tr>
      <tr><td class="k">Mobile number</td><td class="v">${esc(cust.mobile)||'—'}</td></tr>
      ${(cust.address||cust.village||cust.district) ? `<tr><td class="k">Address</td><td class="v">${esc([cust.address,cust.village,cust.district,cust.state].filter(Boolean).join(', '))}</td></tr>` : ''}
      <tr><td class="k">Customer GSTIN</td><td class="v">${esc(cust.gstin) || 'Unregistered'}</td></tr>
      <tr><td class="k">Payment mode</td><td class="v">${esc(s.paymode)}</td></tr>
      <tr><td class="k">Payment status</td><td class="v">${esc(s.paystatus)}</td></tr>
    </table>
    <div class="table-wrap">
      <table class="items-table receipt-items">
        <thead><tr>
          <th>#</th><th>${receiptCashOnly?'Category':'Service'}</th>${receiptCashOnly ? `<th>${items.length===1 && items[0].category==='Cash Withdrawal'?'Withdrawal Amount':items.length===1 && items[0].category==='Cash Deposit'?'Deposit Amount':'Withdrawal/Deposit Amount'}</th><th>Service Charge</th>` : '<th>Qty</th><th>Rate</th><th>Taxable</th>'}<th>GST</th><th>GST amt</th><th>Total</th>
        </tr></thead>
        <tbody>${itemsRows}</tbody>
      </table>
    </div>
    <div class="receipt-totals">
      <div class="row"><span>${receiptCashOnly ? (items.length===1 && items[0].category==='Cash Withdrawal' ? 'Withdrawal Amount' : items.length===1 && items[0].category==='Cash Deposit' ? 'Deposit Amount' : 'Withdrawal/Deposit Amount') : 'Taxable amount'}</span><span>${fmtMoney(taxable)}</span></div>
      ${(receiptCashOnly || receiptServiceChargeTotal>0) ? `<div class="row"><span>Service Charge</span><span>${fmtMoney(receiptServiceChargeTotal)}</span></div>` : ''}
      ${gstTotal>0 ? `<div class="row"><span>CGST</span><span>${fmtMoney(cgst)}</span></div>
      <div class="row"><span>SGST</span><span>${fmtMoney(sgst)}</span></div>` : ''}
      ${s.discount>0 ? `<div class="row" style="color:var(--success);"><span>Discount${s.discountType==='pct'?' ('+Number(s.discountVal)+'%)':''}</span><span>− ${fmtMoney(s.discount)}</span></div>` : ''}
      <div class="row grand"><span>Grand total</span><span>${fmtMoney(grand)}</span></div>
    </div>
    <div class="receipt-words">Amount in words: <b>${numberToWordsINR(grand)}</b></div>
    <div class="receipt-sign">
      <div>Customer signature</div>
      <div>${BIZ.signature ? `<img class="receipt-business-sign" src="${escAttr(BIZ.signature)}" alt="Signature">` : ''}${BIZ.stamp ? `<img class="receipt-business-stamp" src="${escAttr(BIZ.stamp)}" alt="Stamp">` : ''}${(BIZ.signature||BIZ.stamp) ? '<br>' : ''}Operator Signature</div>
    </div>
    <div class="receipt-qr-wrap receipt-qr-pair">
      <div class="receipt-qr-item"><img class="receipt-qr" src="${qrSrc}" alt="Receipt verification QR"><span>Scan to check receipt status</span></div>
      ${paymentQrSrc ? `<div class="receipt-qr-item"><img class="receipt-qr" src="${paymentQrSrc}" alt="UPI payment QR"><span>Scan to pay</span></div>` : `<div class="receipt-qr-item receipt-payment-setup"><span>Payment QR unavailable</span><small>Add your UPI ID in Settings → Business details.</small></div>`}
    </div>
    <div class="receipt-thanks">Thank you for choosing ${esc(BIZ.name)}!</div>
    <div class="receipt-legal">This is a computer generated invoice and does not require a physical signature.</div>
  `;
  const workStatusEl=document.getElementById('receipt-workstatus');
  const payStatusEl=document.getElementById('receipt-paystatus');
  if(workStatusEl) workStatusEl.value=String(s.workstatus||'Pending');
  if(payStatusEl) payStatusEl.value=String(s.paystatus||'Pending');
  openModalEl('receipt-modal');
}
async function updateReceiptStatuses(){
  const s=currentReceiptService;
  if(!s) return;
  const workstatus=document.getElementById('receipt-workstatus')?.value || s.workstatus || 'Pending';
  const paystatus=document.getElementById('receipt-paystatus')?.value || s.paystatus || 'Pending';
  const allowedWork=['Pending','Processing','Completed'];
  const allowedPay=['Paid','Pending','Partial'];
  if(!allowedWork.includes(workstatus) || !allowedPay.includes(paystatus)){
    showToast('Invalid receipt status.', 'err');
    return;
  }
  if(String(s.workstatus||'Pending')===workstatus && String(s.paystatus||'Pending')===paystatus){
    showToast('No status changes to save.', 'ok');
    return;
  }
  s.workstatus=workstatus;
  s.paystatus=paystatus;
  s.updatedAt=Date.now();
  s.updatedBy=cloudActorId();
  s.revision=Math.max(1,Number(s.revision)||0)+1;
  s.operationId=newOperationId();
  await sset(KEY.SERVICES,SERVICES);
  rebuildIndexes();
  markCloudSyncDirty('services');
  try{ await publishPublicReceiptStatus(s); }catch(e){ console.warn('Live QR status update failed:',e); }
  renderServices();
  renderDashboard();
  await openReceipt(s.id);
  showToast('Receipt status updated.', 'ok');
}
function markDuplicate(){
  if(!currentReceiptService) return;
  openReceipt(currentReceiptService.id, true);
  showToast('Marked as duplicate reprint', 'ok');
}
function printReceiptA4(){
  if(!currentReceiptService){ showToast('Open a receipt before printing.','err'); return; }
  const source=document.getElementById('receipt-content');
  if(!source || !source.innerHTML.trim()){
    showToast('Receipt is not ready. Please open the receipt again.','err');
    return;
  }

  // Direct print: do NOT open the portal's in-app A4 preview.
  // A separate print document isolates the receipt from the portal shell,
  // modal, scrolling and screen-only CSS. Authentication/state is untouched.
  const win=window.open('', '_blank', 'width=900,height=1000');
  if(!win){
    showToast('Please allow pop-ups to print the invoice','err');
    return;
  }

  const css=[];
  for(const ss of Array.from(document.styleSheets)){
    try{
      for(const rule of Array.from(ss.cssRules||[])) css.push(rule.cssText);
    }catch(_e){ /* inaccessible external stylesheet rules are skipped */ }
  }

  const html=`<!doctype html>
<html><head>
<meta charset="utf-8">
<title>${escapeHtmlForPrint(currentReceiptService.receiptNo || 'Invoice')} — A4 Invoice</title>
<style>
${css.join('\n')}
html,body{margin:0!important;padding:0!important;background:#fff!important;color:#111!important;}
@page{size:A4;margin:0;}
*{box-sizing:border-box;}
body{width:210mm;min-height:297mm;background:#fff!important;}
.print-sheet{width:210mm!important;min-height:297mm!important;margin:0!important;padding:12mm!important;background:#fff!important;color:#111!important;box-shadow:none!important;}
.print-sheet .receipt{width:100%!important;max-width:none!important;margin:0!important;padding:0!important;background:#fff!important;color:#152a3d!important;box-shadow:none!important;border:0!important;}
.print-sheet .receipt *{color:inherit;}
.print-sheet .receipt-watermark{display:none!important;}
.print-sheet .receipt-address{color:#435b70!important;font-size:10.5px!important;line-height:1.45!important;font-weight:600!important;white-space:pre-line!important;overflow-wrap:anywhere!important;}
.print-sheet .receipt-phone{color:#5a7186!important;font-size:10.5px!important;line-height:1.5!important;margin-top:2px!important;}
.print-sheet .receipt-phone b{color:#152a3d!important;}
.print-sheet .inv-title{color:#171717!important;}
.print-sheet .inv-bizline{color:#5a7186!important;}
.print-sheet .inv-bizline b{color:#152a3d!important;}
.print-sheet .receipt-meta{color:#5a7186!important;border-bottom-color:#dde6ee!important;}
.print-sheet .receipt-meta b{color:#152a3d!important;}
.print-sheet .receipt-table td.k{color:#5a7186!important;}
.print-sheet .receipt-table td.v{color:#152a3d!important;}
.print-sheet .muted,.print-sheet .receipt-items .muted{color:#5a7186!important;}
.print-sheet .receipt-items th,.print-sheet .items-table th{background:#e9f7f1!important;color:#152a3d!important;}
.print-sheet .receipt-items td,.print-sheet .items-table td{color:#152a3d!important;}
.print-sheet .receipt-totals{background:#e9f7f1!important;color:#435b70!important;}
.print-sheet .receipt-totals .row{color:#435b70!important;}
.print-sheet .receipt-totals .row.grand{color:#152a3d!important;border-top-color:#c7d7e5!important;}
.print-sheet .receipt-words{color:#5a7186!important;}
.print-sheet .receipt-sign{color:#5a7186!important;}
.print-sheet .receipt-sign div{border-top-color:#b9c8d6!important;}
.print-sheet .receipt-sign div:last-child{padding-top:0!important;line-height:1.08!important;}
.print-sheet .receipt-legal{color:#8ba2b5!important;}
.print-sheet .receipt-thanks{color:#0b8f63!important;}
.print-sheet .receipt-dup{color:#8a5a00!important;}
.print-sheet .receipt-head{margin:0 0 12px!important;padding:0 0 10px!important;display:flex!important;align-items:center!important;justify-content:space-between!important;gap:12mm!important;border-bottom:1px solid #ddd!important;}
.print-sheet .receipt-brand-left{flex:0 0 45%!important;display:flex!important;align-items:center!important;justify-content:flex-start!important;min-width:0!important;}
.print-sheet .receipt-brand-right{flex:1 1 55%!important;min-width:0!important;text-align:right!important;padding-left:4mm!important;}
.print-sheet .receipt-header-img{width:62mm!important;max-width:100%!important;max-height:24mm!important;height:auto!important;object-fit:contain!important;object-position:left center!important;margin:0!important;}
.print-sheet .items-table{font-size:9.5px!important;}
.print-sheet .items-table th,.print-sheet .items-table td{padding:4px 5px!important;line-height:1.35!important;}
.print-sheet tr,.print-sheet .receipt-totals,.print-sheet .receipt-sign,.print-sheet .receipt-meta,.print-sheet .receipt-table{page-break-inside:avoid;}
@media print{html,body{width:210mm!important;min-height:297mm!important;overflow:visible!important;}body{print-color-adjust:exact;-webkit-print-color-adjust:exact;}}
</style></head><body>
<div class="print-sheet">${source.innerHTML}</div>
<script>
(function(){
  function doPrint(){
    try{ window.focus(); window.print(); }catch(e){}
  }
  function ready(){
    var imgs=Array.prototype.slice.call(document.images||[]);
    var fonts=document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve();
    Promise.all([fonts, Promise.all(imgs.map(function(img){
      return img.complete ? Promise.resolve() : new Promise(function(resolve){
        img.addEventListener('load',resolve,{once:true});
        img.addEventListener('error',resolve,{once:true});
      });
    }))]).then(function(){ setTimeout(doPrint,150); });
  }
  if(document.readyState==='complete') ready(); else window.addEventListener('load',ready,{once:true});
  window.addEventListener('afterprint',function(){ setTimeout(function(){ window.close(); },200); },{once:true});
})();
<\/script>
</body></html>`;

  win.document.open();
  win.document.write(html);
  win.document.close();
  win.focus();
}

// Backward-compatible handler for any existing preview button; printing is now direct.
function confirmPrintReceiptA4(){ printReceiptA4(); }

function escapeHtmlForPrint(value){
  return String(value==null?'':value).replace(/[&<>"']/g, ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
// Whichever way printing ends (dialog confirmed, cancelled, or the OS print
// sheet dismissed), always clear the flag so the next print — receipt or
// whole-page — starts from a clean state.
window.addEventListener('afterprint', ()=>{ document.body.classList.remove('print-receipt'); });

/* =========================================================
   REPORTS
========================================================= */
// BUGFIX: 'week'/'month'/'year' used `new Date(dateStr)` on plain
// "YYYY-MM-DD" strings, which JS parses as UTC midnight, then compared
// against `now`/`weekAgo` built from *local* time (same class of bug
// todayStr() already had to work around for IST). Near a day boundary in
// India (UTC+5:30) this could silently drop or include the wrong day's
// entries in reports. localDateFromStr() builds the date from its
// components in local time so all range comparisons are apples-to-apples.
function localDateFromStr(dateStr){
  if(!dateStr) return new Date(NaN);
  const [y,m,d] = dateStr.split('-').map(Number);
  return new Date(y, (m||1)-1, d||1);
}
function inRange(dateStr, range){
  const d = localDateFromStr(dateStr); const now = new Date();
  if(range==='all') return true;
  if(range==='today') return dateStr===todayStr();
  if(range==='week'){ const weekAgo = new Date(); weekAgo.setDate(now.getDate()-7); return d>=weekAgo; }
  if(range==='month'){ return d.getMonth()===now.getMonth() && d.getFullYear()===now.getFullYear(); }
  if(range==='year'){ return d.getFullYear()===now.getFullYear(); }
  return true;
}
function renderReports(){
  const range = document.getElementById('report-range').value;
  const filtered = SERVICES.filter(s=>inRange(s.date, range));
  const income = filtered.reduce((a,s)=>a+Number(s.amount||0),0);
  const pending = filtered.filter(s=>s.workstatus!=='Completed').length;
  const completed = filtered.filter(s=>s.workstatus==='Completed').length;
  const newCust = CUSTOMERS.filter(c=>inRange(c.regdate, range)).length;
  document.getElementById('report-stats').innerHTML = [
    {lbl:'Income (selected range)', val:fmtMoney(income), accent:'var(--success)'},
    {lbl:'Entries', val:filtered.length, accent:'var(--blue)'},
    {lbl:'Pending work', val:pending, accent:'var(--warn)'},
    {lbl:'Completed work', val:completed, accent:'var(--success)'},
    {lbl:'New registrations', val:newCust, accent:'var(--navy)'},
  ].map(s=>`<div class="stat-card" style="--accent:${s.accent}"><div class="lbl">${s.lbl}</div><div class="val">${s.val}</div></div>`).join('');

  const catMap = {};
  filtered.forEach(s=>serviceItems(s).forEach(it=>{
    const cat = it.category || 'Other';
    catMap[cat] = catMap[cat] || {count:0, rev:0};
    catMap[cat].count++;
    catMap[cat].rev += Number(it.amount!=null ? it.amount : (it.qty||1)*(it.rate||0));
  }));
  document.getElementById('report-service').innerHTML = Object.entries(catMap).sort((a,b)=>b[1].rev-a[1].rev)
    .map(([cat,v])=>`<tr><td>${esc(cat)}</td><td>${v.count}</td><td>${fmtMoney(v.rev)}</td></tr>`).join('') || `<tr><td colspan="3" class="empty-row">No data for this range.</td></tr>`;

  const opMap = {};
  filtered.forEach(s=>{ const op=s.operator||'Staff'; opMap[op]=opMap[op]||{count:0,rev:0}; opMap[op].count++; opMap[op].rev+=Number(s.amount||0); });
  document.getElementById('report-operator').innerHTML = Object.entries(opMap).sort((a,b)=>b[1].rev-a[1].rev)
    .map(([op,v])=>`<tr><td>${esc(op)}</td><td>${v.count}</td><td>${fmtMoney(v.rev)}</td></tr>`).join('') || `<tr><td colspan="3" class="empty-row">No data for this range.</td></tr>`;

  const work = filtered.filter(s=>s.workstatus!=='Completed').sort((a,b)=>new Date(a.expected||'2100-01-01')-new Date(b.expected||'2100-01-01'));
  document.getElementById('report-work').innerHTML = work.length ? work.map(s=>{
    const cust = getCustomer(s.customerId);
    return `<tr><td class="mono">${s.id}</td><td>${esc(cust?cust.name:'—')}</td><td>${esc(serviceLabel(s))}</td><td>${statusPill(s.workstatus)}</td><td>${fmtDate(s.expected)}</td></tr>`;
  }).join('') : `<tr><td colspan="5" class="empty-row">No pending work in this range.</td></tr>`;
}
function exportReportCSV(){
  const range = document.getElementById('report-range').value;
  const filtered = SERVICES.filter(s=>inRange(s.date, range));
  let csv = 'Service ID,Customer,Mobile,Services,Taxable Amount,GST Amount,Discount,Total Amount,Payment Mode,Payment Status,Work Status,Date,Receipt No\n';
  filtered.forEach(s=>{
    const cust = getCustomer(s.customerId) || {};
    const taxable = s.taxable != null ? s.taxable : s.amount;
    const gstAmt = s.gst != null ? s.gst : 0;
    const discAmt = s.discount != null ? s.discount : 0;
    csv += [s.id, cust.name||'', cust.mobile||'', serviceLabel(s), taxable, gstAmt, discAmt, s.amount, s.paymode, s.paystatus, s.workstatus, s.date, s.receiptNo||''].map(v=>`"${String(v).replace(/"/g,'""')}"`).join(',') + '\n';
  });
  const blob = new Blob([csv], {type:'text/csv'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `DESC_report_${range}_${todayStr()}.csv`; a.click();
  showToast('Report exported as CSV', 'ok');
}

/* =========================================================
   NOTIFICATIONS
========================================================= */
function computeNotifications(){
  const list = [];
  const today = todayStr();
  SERVICES.forEach(s=>{
    const cust = getCustomer(s.customerId);
    const overdue = s.expected && s.expected < today && s.workstatus!=='Completed';
    if(s.workstatus!=='Completed'){
      list.push({
        type: overdue ? 'overdue' : 'pending',
        priority: overdue ? 0 : 2,
        text:`${esc(cust?cust.name:'Customer')} — ${esc(serviceLabel(s))} (${s.id}) is still ${s.workstatus.toLowerCase()}${overdue?' and past its expected date':''}.`
      });
    }
    if(s.paystatus!=='Paid'){
      // BUGFIX: this used to show fmtMoney(s.amount) — the FULL invoice
      // total — even for a Partial payment where most of it was already
      // paid. A customer who paid ₹900 of a ₹1000 bill was shown as owing
      // ₹1000. Use the actual remaining balance instead.
      list.push({
        type:'due', priority: s.paystatus==='Pending' ? 1 : 3,
        text:`${esc(cust?cust.name:'Customer')} has a ${s.paystatus.toLowerCase()} payment of ${fmtMoney(smartDueForService(s))} for ${esc(serviceLabel(s))}.`
      });
    }
  });
  // Smart sort: most urgent (overdue work, then unpaid dues) surface first.
  return list.sort((a,b)=>a.priority-b.priority);
}
// PERF: updateNotifBadge() used to call computeNotifications() itself, so
// every renderNotifications() call scanned SERVICES twice (once to build
// the list, again just for the count). Accepting an optional pre-computed
// list avoids the redundant second pass.
function updateNotifBadge(list){
  const n = (list || computeNotifications()).length;
  const b = document.getElementById('notif-count');
  if(n>0){ b.style.display='inline-block'; b.textContent = n>99?'99+':n; } else { b.style.display='none'; }
}
function renderNotifications(){
  const list = computeNotifications();
  const labels = {overdue:'Overdue', pending:'Pending', due:'Due'};
  document.getElementById('notif-list').innerHTML = list.length ? list.map(n=>`
    <div class="notif-row">
      <span class="pill ${n.type==='overdue'?'pill-danger':n.type==='pending'?'pill-warn':'pill-danger'}">${labels[n.type]}</span>
      <span style="font-size:13.5px;">${n.text}</span>
    </div>`).join('') : `<div class="empty-row">✅ No reminders — everything is up to date.</div>`;
  updateNotifBadge(list);
}

/* =========================================================
   USER PROFILE
   NOTE: Profile fields are app-local/user-scoped data. Firebase
   Authentication is not modified by this feature.
========================================================= */
function currentAuthUser(){ return (_fb && _fb.auth && _fb.auth.currentUser) ? _fb.auth.currentUser : null; }
function profileInitials(name,email){
  const source=String(name||email||'U').trim();
  const parts=source.split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0]||'U') + (parts.length>1 ? parts[parts.length-1][0] : '')).toUpperCase().slice(0,2);
}
function handleProfileImageUpload(e,kind){
  const file=e.target.files?.[0];
  if(!file)return;
  if(file.size>3*1024*1024){showToast('Image must be 3 MB or smaller','err');e.target.value='';return;}
  const r=new FileReader();
  r.onload=()=>{
    BIZ[kind]=r.result;
    const status=document.getElementById(`profile-${kind}-status`);
    if(status) status.textContent='Image selected — save changes to apply it.';
    showToast(`${kind==='signature'?'Signature':'Stamp'} selected`,'ok');
  };
  r.readAsDataURL(file);
}
function clearProfileImage(kind){
  BIZ[kind]='';
  const input=document.getElementById(`profile-${kind}`);
  if(input) input.value='';
  const status=document.getElementById(`profile-${kind}-status`);
  if(status) status.textContent='Removed — save changes to apply.';
  showToast(`${kind==='signature'?'Signature':'Stamp'} removed`,'ok');
}
function renderProfileModal(){
  const u=currentAuthUser();
  const email=String(u?.email||'').trim();
  const name=String(USER_PROFILE?.name||'').trim();
  const mobile=String(USER_PROFILE?.mobile||'').trim();
  const address=String(USER_PROFILE?.address||'').trim();
  const initials=profileInitials(name,email);
  const completion = [name,email,mobile,address].filter(Boolean).length * 25;
  const completionBlock = completion < 100 ? `
      <div class="profile-completion"><div><span>Profile completion</span><b>${completion}%</b></div><div class="profile-progress"><i style="width:${completion}%"></i></div></div>` : '';
  const security = u ? 'Signed in securely' : 'Not signed in';
  document.getElementById('user-profile-body').innerHTML=`
    <div class="profile-overview">
      <div class="user-profile-head">
        <div class="user-profile-avatar">${esc(initials)}</div>
        <div class="profile-overview-copy"><h3>${esc(name||'User')}</h3><p>${esc(email||'Signed-in account')}</p><span class="profile-status">● ${esc(security)}</span></div>
      </div>
      ${completionBlock}
    </div>

    <div class="profile-section-title">Personal information</div>
    <div class="grid2 profile-form-grid">
      <div class="field"><label>Full name</label><input id="profile-name" value="${escAttr(name)}" maxlength="80" placeholder="Enter your name"></div>
      <div class="field"><label>Email</label><input value="${escAttr(email)}" readonly aria-readonly="true"></div>
      <div class="field"><label>Mobile number</label><input id="profile-mobile" value="${escAttr(mobile)}" inputmode="tel" maxlength="15" placeholder="Enter mobile number"></div>
      <div class="field"><label>Address</label><input id="profile-address" value="${escAttr(address)}" maxlength="240" placeholder="Enter your address"></div>
    </div>

    <div class="profile-section-title profile-section-spaced">Business details</div>
    <div class="grid2 profile-settings-grid">
      <div class="field"><label>Business name</label><input type="text" id="biz-name"></div>
      <div class="field"><label>Contact mobile</label><input type="text" id="biz-mobile"></div>
      <div class="field"><label>Business address</label><input type="text" id="biz-address"></div>
      <div class="field"><label>GSTIN</label><input type="text" id="biz-gstin" maxlength="15" placeholder="e.g. 09ABCDE1234F1Z5" style="text-transform:uppercase;" oninput="forceUppercase(this,15)"></div>
      <div class="field"><label>UPI ID for receipt payments</label><input type="text" id="biz-upi-id" maxlength="100" placeholder="yourname@bank" autocomplete="off"></div>
    </div>

    <div class="profile-section-title profile-section-spaced">Preferences</div>
    <div class="profile-preference-grid">
      <div class="profile-preference"><div><b>Appearance</b><small>Choose the theme for the entire portal</small></div><select id="profile-theme"><option value="light">Light</option><option value="dark">Dark</option><option value="ocean">Ocean</option><option value="purple">Purple</option><option value="slate">Slate</option><option value="emerald">Emerald</option></select></div>
      <div class="profile-preference"><div><b>Language</b><small>Portal display language</small></div><select id="profile-language"><option value="en">English</option><option value="hi">हिन्दी</option></select></div>
    </div>

    <div class="profile-section-title profile-section-spaced">Signature &amp; stamp</div>
    <div class="profile-preference-grid">
      <div class="profile-preference profile-upload-preference"><div><b>Authorized signature</b><small id="profile-signature-status">${BIZ.signature?'Uploaded':'Not uploaded'}</small></div><div class="profile-upload-actions"><label class="btn btn-ghost btn-sm">Upload<input id="profile-signature" type="file" accept="image/*" hidden onchange="handleProfileImageUpload(event,'signature')"></label><button type="button" class="btn btn-ghost btn-sm" onclick="clearProfileImage('signature')">Remove</button></div></div>
      <div class="profile-preference profile-upload-preference"><div><b>Business stamp</b><small id="profile-stamp-status">${BIZ.stamp?'Uploaded':'Not uploaded'}</small></div><div class="profile-upload-actions"><label class="btn btn-ghost btn-sm">Upload<input id="profile-stamp" type="file" accept="image/*" hidden onchange="handleProfileImageUpload(event,'stamp')"></label><button type="button" class="btn btn-ghost btn-sm" onclick="clearProfileImage('stamp')">Remove</button></div></div>
    </div>
    <div class="profile-section-title profile-section-spaced">Dashboard widgets</div>
    <div class="profile-widget-grid">${[['quick','Quick actions'],['action','Action required'],['recent','Recent services'],['topServices','Top services'],['insights','Smart insights'],['followups','Follow-up manager'],['feedback','Customer feedback'],['messages','Customer messages']].map(([k,l])=>`<label class="profile-widget-toggle"><input type="checkbox" data-widget="${k}" ${DASH_WIDGETS[k]!==false?'checked':''}><span>${l}</span></label>`).join('')}</div>

    <div class="profile-section-title profile-section-spaced">Database backup &amp; restore</div>
    <div class="profile-backup-panel panel">
      <div class="panel-body"><p class="profile-backup-copy">Create an encrypted backup of customers, services, business details and receipt counters, or restore a previous backup.</p>
        <div class="profile-backup-actions"><button class="btn btn-primary" type="button" onclick="downloadBackup()">⬇ Download backup</button><label class="btn btn-ghost" style="margin:0;">⬆ Restore from file<input type="file" accept=".json" style="display:none;" onchange="restoreBackup(event)"></label></div>
      </div>
    </div>`;
  loadSettingsForm();
  document.getElementById('profile-theme').value=THEME;
  document.getElementById('profile-language').value=LANG;
  openModalEl('user-profile-modal');
}
function openUserProfile(){ renderProfileModal(); }
async function saveUserProfile(){
  const name=val('profile-name'), mobile=val('profile-mobile'), address=val('profile-address');
  if(!name){ showToast('Enter your full name','err'); document.getElementById('profile-name')?.focus(); return; }
  if(mobile && !/^[0-9+()\-\s]{7,15}$/.test(mobile)){ showToast('Enter a valid mobile number','err'); document.getElementById('profile-mobile')?.focus(); return; }
  USER_PROFILE={name,mobile,address};
  const ok=await sset(KEY.PROFILE,USER_PROFILE);
  if(!ok) return;
  if(document.getElementById('biz-name')) await saveBizDetails();
  DASH_WIDGETS = Object.assign({}, DASH_WIDGETS); document.querySelectorAll('#user-profile-body [data-widget]').forEach(el=>{DASH_WIDGETS[el.dataset.widget]=el.checked;}); await sset(KEY.DASH_WIDGETS,DASH_WIDGETS);
  await sset(KEY.BIZ,BIZ);
  const theme=document.getElementById('profile-theme')?.value;
  const language=document.getElementById('profile-language')?.value;
  if(PORTAL_THEMES.includes(theme)){ applyTheme(theme); await sset(KEY.THEME,theme); }
  if(language==='en'||language==='hi'){ LANG=language; await sset(KEY.LANG,language); document.getElementById('lang-en').classList.toggle('active',LANG==='en'); document.getElementById('lang-hi').classList.toggle('active',LANG==='hi'); renderNav(); }
  updateProfileChip();
  closeModal('user-profile-modal');
  showToast('Profile updated','ok');
}
function updateProfileChip(){
  const u=currentAuthUser();
  const email=String(u?.email||'').trim();
  const name=String(USER_PROFILE?.name||'').trim();
  const avatar=document.getElementById('profile-chip-avatar');
  const label=document.getElementById('profile-chip-label');
  if(avatar) avatar.textContent=profileInitials(name,email);
  if(label) label.textContent=name||email.split('@')[0]||'Profile';
}

/* =========================================================
   SETTINGS
========================================================= */
function loadSettingsForm(){
  document.getElementById('biz-name').value = BIZ.name;
  document.getElementById('biz-address').value = BIZ.address;
  document.getElementById('biz-mobile').value = BIZ.mobile;
  document.getElementById('biz-gstin').value = BIZ.gstin || '';
  const upiInput=document.getElementById('biz-upi-id');
  if(upiInput) upiInput.value = BIZ.upiId || '';
}
async function saveBizDetails(){
  const gstin = val('biz-gstin');
  if(!isValidGSTIN(gstin)){ showToast('Enter a valid 15-character GSTIN (e.g. 09ABCDE1234F1Z5)', 'err'); document.getElementById('biz-gstin').focus(); return; }
  const upiId=String(val('biz-upi-id')||'').trim();
  if(upiId && !/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)){ showToast('Enter a valid UPI ID (e.g. name@bank)', 'err'); document.getElementById('biz-upi-id').focus(); return; }
  BIZ = { ...BIZ, name: val('biz-name')||BIZ.name, address: val('biz-address'), mobile: val('biz-mobile'), gstin: gstin.toUpperCase(), upiId, signature:BIZ.signature||'', stamp:BIZ.stamp||'' };
  await sset(KEY.BIZ, BIZ);
  showToast('Business details updated', 'ok');
}
async function deriveBackupKey(password,salt){
  if(!window.crypto || !crypto.subtle) throw new Error('Encrypted backup requires HTTPS or localhost.');
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:210000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function downloadBackup(){
  try{
    const password=prompt('Create a password for this encrypted backup (minimum 8 characters):'); if(password===null) return;
    if(password.length<8){ showToast('Backup password must be at least 8 characters','err'); return; }
    const backup={version:3,customers:CUSTOMERS,services:SERVICES,biz:BIZ,receiptSeq:RECEIPT_SEQ,customerSeq:CUSTOMER_SEQ,serviceSeq:SERVICE_SEQ,dashboardWidgets:DASH_WIDGETS,exportedAt:new Date().toISOString()};
    const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),key=await deriveBackupKey(password,salt);
    const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(backup)));
    const out={format:'DESC-BACKUP-V2',kdf:'PBKDF2-SHA256',iterations:210000,cipher:'AES-256-GCM',salt:Array.from(salt),iv:Array.from(iv),data:Array.from(new Uint8Array(cipher))};
    const url=URL.createObjectURL(new Blob([JSON.stringify(out)],{type:'application/json'})); const a=document.createElement('a'); a.href=url; a.download=`DESC_backup_${todayStr()}.json`; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
    showToast('Encrypted backup downloaded','ok');
  }catch(e){ console.error(e); showToast(e.message||'Could not create encrypted backup','err'); }
}
async function restoreBackup(e){
  const file=e.target.files[0]; if(!file) return; const MAX=25*1024*1024;
  if(file.size>MAX){ showToast('Backup file is too large','err'); e.target.value=''; return; }
  if(!confirm('Restoring will replace all current data with the backup. Continue?')){ e.target.value=''; return; }
  const old={customers:CUSTOMERS,services:SERVICES,biz:BIZ,receiptSeq:RECEIPT_SEQ,customerSeq:CUSTOMER_SEQ,serviceSeq:SERVICE_SEQ,dashboardWidgets:DASH_WIDGETS};
  try{
    const envelope=JSON.parse(await file.text()); let data=envelope;
    if(envelope && envelope.format==='DESC-BACKUP-V2'){
      const password=prompt('Enter the backup password:'); if(password===null) throw new Error('Restore cancelled');
      const salt=new Uint8Array(envelope.salt||[]),iv=new Uint8Array(envelope.iv||[]),bytes=new Uint8Array(envelope.data||[]);
      if(salt.length!==16||iv.length!==12||!bytes.length) throw new Error('Invalid encrypted backup');
      const key=await deriveBackupKey(password,salt); const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,bytes); data=JSON.parse(new TextDecoder().decode(plain));
    }
    if(!data||typeof data!=='object'||!Array.isArray(data.customers)||!Array.isArray(data.services)) throw new Error('Backup file is missing customers/services data');
    if(data.customers.length>100000||data.services.length>100000) throw new Error('Backup contains too many records');
    const cids=new Set(),sids=new Set();
    for(const c of data.customers){ if(!c||!c.id||cids.has(c.id)) throw new Error('Duplicate or invalid customer ID in backup'); cids.add(c.id); }

    // Repair orphaned service references without discarding service/receipt data.
    // A deterministic placeholder is created for each missing customer ID, so
    // multiple services linked to the same missing ID remain linked together.
    const repairedCustomerIds=new Map();
    let repairedServiceLinks=0;
    for(const sv of data.services){
      if(!sv||!sv.id||sids.has(sv.id)) throw new Error('Duplicate or invalid service ID in backup');
      sids.add(sv.id);
      const originalCustomerId=String(sv.customerId||'').trim();
      if(originalCustomerId && cids.has(originalCustomerId)){ sv.customerId=originalCustomerId; continue; }
      const missingKey=originalCustomerId || `__missing_customer_for_${sv.id}`;
      let placeholderId=repairedCustomerIds.get(missingKey);
      if(!placeholderId){
        const baseSuffix=String(originalCustomerId||sv.id).replace(/[^A-Za-z0-9_-]/g,'-').slice(0,48) || 'UNKNOWN';
        let candidate=`DESC-CUST-RESTORED-${baseSuffix}`;
        let suffix=2;
        while(cids.has(candidate)){ candidate=`DESC-CUST-RESTORED-${baseSuffix}-${suffix++}`; }
        placeholderId=candidate;
        repairedCustomerIds.set(missingKey,placeholderId);
        cids.add(placeholderId);
        data.customers.push({
          id: placeholderId,
          name: 'Unknown Customer (Restored)',
          guardian: '',
          mobile: '',
          mobile2: '',
          address: '',
          village: '',
          post: '',
          tehsil: '',
          district: '',
          state: '',
          pin: '',
          aadhaar: '',
          pan: '',
          gstin: '',
          dob: '',
          gender: '',
          regdate: sv.date || todayStr(),
          notes: `Automatically created during backup restore. Original missing customer ID: ${originalCustomerId || 'not provided'}.`,
          photo: '',
          docData: '',
          docName: '',
          documents: [],
          createdAt: Date.now(),
          updatedAt: Date.now(),
          updatedBy: cloudActorId(),
          revision: 1,
          operationId: newOperationId(),
          deviceId: DEVICE_ID
        });
      }
      sv.customerId=placeholderId;
      repairedServiceLinks++;
    }

    CUSTOMERS=data.customers; SERVICES=data.services; BIZ=data.biz||BIZ; RECEIPT_SEQ=Number(data.receiptSeq)||0; CUSTOMER_SEQ=Number(data.customerSeq)||0; SERVICE_SEQ=Number(data.serviceSeq)||0; DASH_WIDGETS=Object.assign(DASH_WIDGETS,data.dashboardWidgets||{});

    // A restored backup is a new authoritative local snapshot. Give every
    // restored record a fresh operation ID and a high revision so Firestore's
    // normal conflict resolver does not mistake the backup for an older edit.
    const restoreSyncTime=Date.now();
    for(const c of CUSTOMERS){
      c.revision=Math.max(restoreSyncTime,Number(c.revision)||0)+1;
      c.updatedAt=restoreSyncTime;
      c.updatedBy=cloudActorId();
      c.operationId=newOperationId();
      c.deviceId=DEVICE_ID;
    }
    for(const sv of SERVICES){
      sv.revision=Math.max(restoreSyncTime,Number(sv.revision)||0)+1;
      sv.updatedAt=restoreSyncTime;
      sv.updatedBy=cloudActorId();
      sv.operationId=newOperationId();
      sv.deviceId=DEVICE_ID;
    }

    await sset(KEY.CUSTOMERS,CUSTOMERS); await sset(KEY.SERVICES,SERVICES); await sset(KEY.BIZ,BIZ); await sset(KEY.RECEIPT_SEQ,RECEIPT_SEQ); await sset(KEY.CUSTOMER_SEQ,CUSTOMER_SEQ); await sset(KEY.SERVICE_SEQ,SERVICE_SEQ); await sset(KEY.DASH_WIDGETS,DASH_WIDGETS); rebuildIndexes();
    let cloudRestoreSynced=null;
    if(window.CloudSync&&window.CloudSync.isConnected&&window.CloudSync.isConnected()){
      cloudRestoreSynced=await window.CloudSync.pushAll();
    }
    const restoreMessage=repairedServiceLinks
      ? `Backup restored. Repaired ${repairedServiceLinks} service link(s) using ${repairedCustomerIds.size} placeholder customer(s).`
      : 'Backup restored successfully';
    showToast(cloudRestoreSynced===true
      ? `${restoreMessage} Firestore sync completed.`
      : cloudRestoreSynced===false
        ? `${restoreMessage} Cloud sync is pending; it will retry automatically.`
        : `${restoreMessage} Cloud sync is not connected on this device.`,cloudRestoreSynced===false?'err':'ok');
    renderDashboard(); loadSettingsForm(); const activePage=document.querySelector('.page.active'); if(activePage) showPage(activePage.dataset.page);
  }catch(err){ CUSTOMERS=old.customers; SERVICES=old.services; BIZ=old.biz; RECEIPT_SEQ=old.receiptSeq; CUSTOMER_SEQ=old.customerSeq; SERVICE_SEQ=old.serviceSeq; DASH_WIDGETS=old.dashboardWidgets; showToast('Restore failed: '+(err&&err.message?err.message:'invalid backup'),'err'); }
  finally{ e.target.value=''; }
}



/* =========================================================
   CLOUD SYNC — optional Firebase backend (Firestore + Auth)
   ARCHITECTURE: this app is offline-first. IndexedDB (defined above) is
   always the source of truth the UI reads and writes to instantly. This
   module is a thin, OPTIONAL layer on top of that: once the owner
   connects their own Firebase project, every local write is mirrored to
   Firestore, and a real-time listener pulls in changes made from other
   devices — so the same business data can be worked on from a shop PC
   and a phone at the same time, and survives a lost or broken device.
   With no config saved, this file makes zero network requests beyond
   fonts and behaves exactly like the fully local version.
   Firebase is bundled through npm and Vite for deterministic production builds.
   The app remains offline-first with IndexedDB as its local source of truth.
   Firestore is the online synchronization layer with validation and conflict guards.
========================================================= */
const FIREBASE_SDK_VERSION = '12.16.0'; // informational; SDK is installed through npm
let _fb = null; // { app, auth, db, mod }
let _fbUnsub = { customers:null, services:null, meta:null, updates:null };
// Firestore listeners terminate after an onSnapshot error. Reattach them with
// bounded exponential backoff so transient network/App Check failures recover.
let _fbListenerRetryTimer = null;
let _fbListenerRetryDelay = 1000;
let _fbListenerGeneration = 0;
const FB_LISTENER_MAX_RETRY_MS = 30000;
let _fbApplyingRemote = false;
const _fbLastPushed = { customers:new Map(), services:new Map() };
const _fbLegacyWarned = { customers:new Set(), services:new Set() };
const FB_MAX_DOC_BYTES = 900000; // stay safely under Firestore's 1MB/doc cap
const FB_MAX_BATCH_OPS = 450; // leave headroom below Firestore's 500-op limit
const FB_MAX_BATCH_BYTES = 8 * 1024 * 1024; // conservative request-size guard

function fbSetStatus(kind, text){
  const pill = document.getElementById('cloud-status-pill');
  const detail = document.getElementById('cloud-status-detail');
  const dot = document.getElementById('cloud-sync-dot');
  const btn = document.getElementById('cloud-sync-btn');
  const colors = { off:['var(--sky)','var(--blue)'], ok:['var(--success-bg)','var(--success)'], busy:['var(--warn-bg)','var(--warn)'], err:['var(--danger-bg)','var(--danger)'] };
  const c = colors[kind] || colors.off;
  if(pill){ pill.style.background=c[0]; pill.style.color=c[1];
    pill.textContent = kind==='ok' ? 'Connected — synced' : kind==='busy' ? 'Syncing…' : kind==='err' ? 'Error' : 'Not connected'; }
  if(detail) detail.textContent = text || '';
  if(dot){ dot.style.display = kind==='off' ? 'none' : 'inline-block'; dot.style.background = kind==='ok' ? 'var(--success)' : kind==='err' ? 'var(--danger)' : 'var(--warn)'; }
  if(btn) btn.title = 'Cloud sync: ' + (kind==='ok' ? 'connected' : kind==='busy' ? 'syncing' : kind==='err' ? 'error — click for details' : 'not connected');
}

async function fbLoadSdk(){
  if(_fb && _fb.mod) return _fb.mod;
  let lastError = null;
  for(let attempt=0; attempt<2; attempt++){
    try{
      let loader = window.__FIREBASE_LOAD_AUTH;
      for(let i=0; !loader && i<300; i++){
        await new Promise(r=>setTimeout(r,10));
        loader = window.__FIREBASE_LOAD_AUTH;
      }
      if(typeof loader !== 'function') throw new Error('Firebase bridge module did not initialize.');
      _fb = _fb || {};
      _fb.mod = await loader();
      if(!_fb.mod || typeof _fb.mod.getAuth !== 'function') throw new Error('Firebase Auth module returned an invalid interface.');
      return _fb.mod;
    }catch(e){
      lastError = e;
      if(_fb) delete _fb.mod;
      if(attempt===0) await new Promise(r=>setTimeout(r,100));
    }
  }
  const detail = lastError && lastError.message ? ` ${lastError.message}` : '';
  throw new Error('Firebase Authentication module failed to load.' + detail);
}
async function fbEnsureDataSdk(){
  if(_fb && _fb.dataMod) return _fb.dataMod;
  if(typeof window.__FIREBASE_LOAD_DATA!=='function') throw new Error('Firebase data modules failed to load.');
  _fb = _fb || {};
  _fb.dataMod = await window.__FIREBASE_LOAD_DATA();
  _fb.mod = Object.assign({}, _fb.mod || {}, _fb.dataMod);
  return _fb.dataMod;
}
function cloudMillis(value){ if(value && typeof value.toMillis==='function') return value.toMillis(); return Number(value)||0; }
function normalizeCloudRecord(data){ const out=Object.assign({},data||{}); if(out.createdAt && typeof out.createdAt.toMillis==='function') out.createdAt=out.createdAt.toMillis(); if(out.updatedAt && typeof out.updatedAt.toMillis==='function') out.updatedAt=out.updatedAt.toMillis(); return out; }
function canonicalCloudRecord(name, rec){
  const clean=name==='customers'?sanitizeCloudRecord(name,rec):rec;
  return JSON.stringify(normalizeCloudRecord(clean));
}
function fbRecordsToMap(arr,name){
  const m=new Map(); (arr||[]).forEach(r=>{ if(r&&r.id) m.set(r.id,canonicalCloudRecord(name,r)); }); return m;
}
function remoteIsNewer(local,remote){
  if(!remote) return false;
  const lr=Math.max(0,Number(local&&local.revision)||0);
  const rr=Math.max(0,Number(remote&&remote.revision)||0);
  if(rr!==lr) return rr>lr;
  const lu=Number(local&&local.updatedAt)||0;
  const ru=cloudMillis(remote&&remote.updatedAt);
  if(ru!==lu) return ru>lu;
  return String(remote.deviceId||'')>String(local&&local.deviceId||'');
}

function sanitizeCloudRecord(name, rec){
  if(!rec || typeof rec !== 'object') return rec;
  if(name !== 'customers') return rec;
  // Keep government-ID and uploaded-file fields local-only. These fields are
  // deliberately excluded from Firestore cloud sync.
  const out = Object.assign({}, rec);
  delete out.aadhaar;
  delete out.pan;
  delete out.gstin;
  delete out.dob;
  delete out.photo;
  delete out.docData;
  delete out.docName;
  // Uploaded document metadata/files remain device-local; do not sync them to Firestore.
  delete out.documents;
  return out;
}
function mergeRemoteCustomer(local, remote){
  // Preserve sensitive/local-only fields when a cloud snapshot arrives.
  return Object.assign({}, local || {}, remote || {}, {
    aadhaar: local && local.aadhaar || '',
    pan: local && local.pan || '',
    gstin: local && local.gstin || '',
    dob: local && local.dob || '',
    photo: local && local.photo || '',
    docData: local && local.docData || '',
    docName: local && local.docName || ''
  });
}

const _cloudSyncQueues={customers:Promise.resolve(),services:Promise.resolve(),meta:Promise.resolve()};
const _cloudSyncDirty = { customers:false, services:false, meta:false };
let _cloudAutoSyncTimer = null;
let _cloudAutoSyncRunning = false;
let _cloudAutoSyncStarted = false;
let _cloudRetryDelay = 1000;
const CLOUD_SYNC_DEBOUNCE_MS = 10;
const CLOUD_SYNC_MAX_RETRY_MS = 30000;
const CLOUD_QUEUE_KEY = '__cloud_sync_queue_v3';
const CLOUD_AUDIT_KEY = '__cloud_sync_audit_v3';
let _cloudQueueCache = null;
let _cloudQueueLoadPromise = null;
let _cloudQueueWrite = Promise.resolve();

async function loadCloudQueue(){
  if(_cloudQueueCache) return _cloudQueueCache;
  if(_cloudQueueLoadPromise) return _cloudQueueLoadPromise;
  _cloudQueueLoadPromise=idbGet(CLOUD_QUEUE_KEY).then(v=>{
    _cloudQueueCache=(v&&typeof v==='object')?v:{};
    return _cloudQueueCache;
  }).catch(()=>{ _cloudQueueCache={}; return _cloudQueueCache; }).finally(()=>{ _cloudQueueLoadPromise=null; });
  return _cloudQueueLoadPromise;
}
async function saveCloudQueue(){
  const q=await loadCloudQueue();
  _cloudQueueWrite=_cloudQueueWrite.catch(()=>{}).then(()=>idbSet(CLOUD_QUEUE_KEY,q));
  return _cloudQueueWrite;
}
async function addCloudAudit(event, details={}){
  const row={id:'AUD-'+crypto.randomUUID(),event,at:Date.now(),deviceId:DEVICE_ID,userId:(_fb?.auth?.currentUser?.uid)||null,...details};
  try{
    const old=await idbGet(CLOUD_AUDIT_KEY); const list=Array.isArray(old)?old:[];
    list.push(row); if(list.length>250) list.splice(0,list.length-250); await idbSet(CLOUD_AUDIT_KEY,list);
  }catch(e){ console.warn('Sync audit local write failed',e); }
  return row;
}
function queueId(collection,id,uid){ return `${uid}:${collection}:${id}`; }
async function enqueueCollectionDiff(name, arr){
  if(name!=='customers' && name!=='services') return;
  const queue=await loadCloudQueue();
  const uid=_fb?.auth?.currentUser?.uid; if(!uid) return;
  const current=fbRecordsToMap(arr,name), previous=_fbLastPushed[name];
  const now=Date.now();
  for(const [id,json] of current){
    if(previous.get(id)===json) continue;
    let rec=arr.find(x=>x.id===id); if(!rec) continue;
    const operationId=rec.operationId || ('OP-'+crypto.randomUUID());
    const revision=Math.max(1,Number(rec.revision)||1);
    const key=queueId(name,id,uid);
    queue[key]={key,uid,collection:name,id,op:'set',revision,operationId,queuedAt:queue[key]?.queuedAt||now};
    await addCloudAudit('queued',{collection:name,recordId:id,revision,operationId});
  }
  for(const [id,json] of previous){
    if(current.has(id)) continue;
    let prior={}; try{ prior=JSON.parse(json)||{}; }catch(_){ }
    const operationId='OP-'+crypto.randomUUID();
    const revision=Math.max(1,(Number(prior.revision)||0)+1);
    const key=queueId(name,id,uid);
    queue[key]={key,uid,collection:name,id,op:'delete',revision,operationId,queuedAt:queue[key]?.queuedAt||now,deleteAt:now};
    await addCloudAudit('queued',{collection:name,recordId:id,revision,operationId,op:'delete'});
  }
  await saveCloudQueue();
}
function markCloudSyncDirty(name){
  if(name==='customers'||name==='services'||name==='meta'){
    _cloudSyncDirty[name]=true;
    if(!_fbApplyingRemote) scheduleCloudSync(CLOUD_SYNC_DEBOUNCE_MS);
  }
}
function scheduleCloudSync(delay=CLOUD_SYNC_DEBOUNCE_MS){
  if(!_cloudAutoSyncStarted || !window.CloudSync.isConnected()) return;
  if(_cloudAutoSyncTimer) clearTimeout(_cloudAutoSyncTimer);
  _cloudAutoSyncTimer=setTimeout(()=>{
    _cloudAutoSyncTimer=null;
    fbFlushDirty().catch(e=>console.error('Scheduled cloud sync failed',e));
  }, Math.max(0,delay));
}
async function fbApplySyncOperation(op){
  if(!_fb?.db || !_fb?.auth?.currentUser) return false;
  const mod=_fb.mod, uid=_fb.auth.currentUser.uid;
  const colRef=mod.collection(_fb.db,'businesses',uid,op.collection);
  const ref=mod.doc(colRef,op.id);
  const arr=op.collection==='customers'?CUSTOMERS:SERVICES;
  const local=arr.find(x=>x.id===op.id);
  let result={status:'skipped'};
  await mod.runTransaction(_fb.db,async tx=>{
    const snap=await tx.get(ref);
    const remote=snap.exists()?normalizeCloudRecord(snap.data()):null;
    if(remote && remote.lastOperationId===op.operationId){ result={status:'already'}; return; }
    const remoteRevision=Math.max(0,Number(remote?.revision)||0);
    const localRevision=Math.max(1,Number(op.revision)||1);
    const remoteUpdated=cloudMillis(remote?.updatedAt);
    const localUpdated=Number(local?.updatedAt)||Number(op.deleteAt)||Number(op.queuedAt)||Date.now();
    const remoteWins=!!remote && (remoteRevision>localRevision || (remoteRevision===localRevision && (remoteUpdated>localUpdated || (remoteUpdated===localUpdated && String(remote.deviceId||'')>String(local?.deviceId||DEVICE_ID)))));
    if(remoteWins){ result={status:'conflict',remote}; return; }
    if(op.op==='delete'){
      if(snap.exists()) tx.delete(ref);
      result={status:'committed'};
      return;
    }
    if(!local || !local.id || String(local.id)!==String(op.id)){ result={status:'stale'}; return; }
    if(!local || typeof local!=='object' || !Number.isFinite(Number(local.revision||op.revision||1))){ throw new Error(`Invalid ${op.collection}/${op.id}: missing or invalid revision.`); }
    const payload=JSON.parse(JSON.stringify(sanitizeCloudRecord(op.collection,local)));
    if(!payload || String(payload.id)!==String(op.id)){ throw new Error(`Invalid ${op.collection}/${op.id}: record identity validation failed.`); }
    const bytes=new Blob([JSON.stringify(payload)]).size;
    if(bytes>FB_MAX_DOC_BYTES) throw new Error(`${op.collection}/${op.id} exceeds the Firestore document size guard.`);
    tx.set(ref,Object.assign({},payload,{revision:localRevision,operationId:op.operationId,lastOperationId:op.operationId,deviceId:DEVICE_ID,updatedBy:uid,updatedAt:mod.serverTimestamp()}),{merge:false});
    result={status:'committed'};
  });
  if(result.status==='conflict' && result.remote){
    _fbApplyingRemote=true;
    const remote=result.remote;
    const idx=arr.findIndex(x=>x.id===op.id);
    const merged=op.collection==='customers'?mergeRemoteCustomer(idx>=0?arr[idx]:null,remote):Object.assign({},idx>=0?arr[idx]:{},remote);
    if(idx>=0) arr[idx]=merged; else arr.push(merged);
    _fbLastPushed[op.collection].set(op.id,canonicalCloudRecord(op.collection,merged));
    await sset(op.collection==='customers'?KEY.CUSTOMERS:KEY.SERVICES,arr);
    _fbApplyingRemote=false;
    await addCloudAudit('conflict',{collection:op.collection,recordId:op.id,operationId:op.operationId,resolution:'remote-wins',remoteRevision:Number(remote.revision)||0,localRevision:Number(op.revision)||0});
    return result;
  }
  await addCloudAudit(result.status==='committed'?'uploaded':'confirmed',{collection:op.collection,recordId:op.id,operationId:op.operationId,revision:op.revision,status:result.status});
  if(result.status==='committed' && op.collection==='services' && local){
    try{ await publishPublicReceiptStatus(local); }catch(e){ console.warn('Live QR status publish after sync failed:', e); }
  }
  return result;
}
async function fbSyncCollection(name, arr){
  if(!_fb || !_fb.db || _fbApplyingRemote) return;
  const queue=await loadCloudQueue();
  const uid=_fb.auth.currentUser.uid;
  const ops=Object.values(queue).filter(x=>x.uid===uid && x.collection===name);
  if(!ops.length) return;
  fbSetStatus('busy', `Syncing ${ops.length} ${name} change(s)…`);
  try{
    // Keep concurrency bounded: Firestore transactions are stronger than a batch
    // for conflict safety, while this small worker pool keeps throughput high.
    let cursor=0, failed=0;
    const worker=async()=>{
      while(cursor<ops.length){
        const op=ops[cursor++];
        try{
          const arrNow=op.collection==='customers'?CUSTOMERS:SERVICES;
          const current=arrNow.find(x=>x.id===op.id);
          // If a newer local revision replaced this queue item, update the queue
          // to the newest operation rather than uploading stale data.
          if(op.op==='set' && !current){
            delete queue[op.key];
            await saveCloudQueue();
            continue;
          }
          if(op.op==='set' && current && (String(current.operationId||'')!==String(op.operationId||'') || Number(current.revision||0)!==Number(op.revision||0))){
            op.operationId=current.operationId||('OP-'+crypto.randomUUID());
            op.revision=Math.max(1,Number(current.revision)||1);
            op.queuedAt=Date.now();
            queue[op.key]=op;
            await saveCloudQueue();
          }
          const result=await fbApplySyncOperation(op);
          delete queue[op.key];
          await saveCloudQueue();
          if(result.status==='conflict') fbSetStatus('ok','Conflict resolved automatically');
        }catch(e){ failed++; console.error('Sync operation failed',op,e); }
      }
    };
    await Promise.all(Array.from({length:Math.min(8,ops.length)},()=>worker()));
    await saveCloudQueue();
    const remaining=Object.values(queue).some(x=>x.collection===name);
    if(failed||remaining) throw new Error(`${failed||'Pending'} sync operation(s) remain queued.`);
    fbSetStatus('ok',`Last synced ${new Date().toLocaleTimeString()}`);
  }catch(e){
    console.error('Cloud sync failed for',name,e); fbSetStatus('err','Sync retry scheduled'); throw e;
  }
}
async function queueCloudSync(name){
  const previous=_cloudSyncQueues[name].catch(()=>{});
  _cloudSyncQueues[name]=previous.then(()=>name==='meta'?fbSyncMeta({biz:BIZ,receiptSeq:RECEIPT_SEQ,customerSeq:CUSTOMER_SEQ,serviceSeq:SERVICE_SEQ}):fbSyncCollection(name,name==='customers'?CUSTOMERS:SERVICES));
  return _cloudSyncQueues[name];
}
async function fbFlushDirty(){
  if(_cloudAutoSyncRunning || !window.CloudSync.isConnected() || _fbApplyingRemote || navigator.onLine===false) return false;
  const dirty=Object.keys(_cloudSyncDirty).filter(k=>_cloudSyncDirty[k]);
  const queue=await loadCloudQueue();
  const uid=_fb.auth.currentUser?.uid;
  const queuedCollections=new Set(Object.values(queue).filter(x=>x.uid===uid).map(x=>x.collection));
  dirty.push(...[...queuedCollections].filter(x=>!dirty.includes(x)));
  if(!dirty.length) return true;
  _cloudAutoSyncRunning=true; let hadError=false;
  try{
    await Promise.all(dirty.map(async name=>{
      _cloudSyncDirty[name]=false;
      try{ if(name==='customers'||name==='services') await enqueueCollectionDiff(name,name==='customers'?CUSTOMERS:SERVICES); await queueCloudSync(name); }
      catch(e){ hadError=true; _cloudSyncDirty[name]=true; console.error('Cloud sync retry scheduled for',name,e); }
    }));
    if(hadError){ _cloudRetryDelay=Math.min(_cloudRetryDelay*2,CLOUD_SYNC_MAX_RETRY_MS); scheduleCloudSync(_cloudRetryDelay); return false; }
    _cloudRetryDelay=1000;
    if(Object.values(_cloudSyncDirty).some(Boolean)) scheduleCloudSync(CLOUD_SYNC_DEBOUNCE_MS);
    return true;
  }finally{ _cloudAutoSyncRunning=false; }
}
function startCloudAutoSync(){ if(_cloudAutoSyncStarted) return; _cloudAutoSyncStarted=true; _cloudRetryDelay=1000; scheduleCloudSync(10); }
function stopCloudAutoSync(){ if(_cloudAutoSyncTimer){clearTimeout(_cloudAutoSyncTimer);_cloudAutoSyncTimer=null;} _cloudAutoSyncStarted=false; _cloudRetryDelay=1000; }

async function fbSyncMeta(partial){
  if(!_fb || !_fb.db || _fbApplyingRemote) return;
  const uid = _fb.auth.currentUser && _fb.auth.currentUser.uid;
  if(!uid) return;
  try{
    const mod = _fb.mod;
    const ref = mod.doc(_fb.db, 'businesses', uid);
    await mod.setDoc(ref, Object.assign({}, partial, {updatedAt:mod.serverTimestamp()}), {merge:true});
    fbSetStatus('ok', `Last synced ${new Date().toLocaleTimeString()}`);
  }catch(e){
    console.error('Cloud meta sync failed', e);
    fbSetStatus('err', 'Sync failed: ' + (e && e.message ? e.message : e));
    throw e;
  }
}


let PRODUCT_UPDATES = [];
let PRODUCT_UPDATE_SEEN = new Set();
let REMOTE_SYSTEM_CONFIG = { maintenance:false, announcementsEnabled:true, features:{} };
let _remoteSystemUnsub = null;
function removeRemoteMaintenanceOverlay(){ const el=document.getElementById('remote-maintenance-overlay'); if(el) el.remove(); }
function renderRemoteMaintenanceOverlay(){
  removeRemoteMaintenanceOverlay();
  if(!REMOTE_SYSTEM_CONFIG.maintenance) return;
  const msg=updateTextSafe(REMOTE_SYSTEM_CONFIG.maintenanceMessage||'Scheduled maintenance in progress. Please try again shortly.');
  const el=document.createElement('div'); el.id='remote-maintenance-overlay'; el.innerHTML=`<div style="position:fixed;inset:0;z-index:99999;background:rgba(10,14,18,.97);display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,sans-serif;"><div style="max-width:560px;text-align:center;padding:34px;border:1px solid rgba(255,255,255,.12);border-radius:22px;background:#17191b;box-shadow:0 24px 70px rgba(0,0,0,.45);"><div style="font-size:44px">🛠️</div><h1 style="margin:12px 0;color:#fff;font-size:28px">Under maintenance</h1><p style="margin:0;color:#b8bec6;line-height:1.7;white-space:pre-wrap">${msg}</p><p style="margin:18px 0 0;color:#6fd7ad;font-size:12px">Digital Empire Service Center</p></div></div>`; document.body.appendChild(el);
}
async function loadRemoteSystemConfig(mod){
  try{
    const ref=mod.doc(_fb.db,'system','config');
    const snap=await mod.getDoc(ref);
    REMOTE_SYSTEM_CONFIG=snap.exists()?Object.assign({maintenance:false,announcementsEnabled:true,features:{}},snap.data()):{maintenance:false,announcementsEnabled:true,features:{}};
    window.__DE_REMOTE_CONFIG=REMOTE_SYSTEM_CONFIG;
    if(REMOTE_SYSTEM_CONFIG.announcementsEnabled===false){ PRODUCT_UPDATES=[]; renderProductUpdates(); }
    else if(!PRODUCT_UPDATES.length) fbLoadProductUpdatesOnce(mod).catch(()=>{});
    renderRemoteMaintenanceOverlay();
    if(_remoteSystemUnsub) _remoteSystemUnsub();
    _remoteSystemUnsub=mod.onSnapshot(ref,s=>{ REMOTE_SYSTEM_CONFIG=s.exists()?Object.assign({maintenance:false,announcementsEnabled:true,features:{}},s.data()):{maintenance:false,announcementsEnabled:true,features:{}}; window.__DE_REMOTE_CONFIG=REMOTE_SYSTEM_CONFIG; if(REMOTE_SYSTEM_CONFIG.announcementsEnabled===false){PRODUCT_UPDATES=[];renderProductUpdates();} else {fbLoadProductUpdatesOnce(mod).catch(()=>{});} renderRemoteMaintenanceOverlay(); },e=>console.warn('Remote system config listener failed',e));
  }catch(e){ console.warn('Remote system config unavailable:',e); }
}

function updateTextSafe(v){ return String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function formatUpdateDate(v){
  try{
    const d = v && typeof v.toDate === 'function' ? v.toDate() : new Date(v);
    return isNaN(d.getTime()) ? '' : d.toLocaleString();
  }catch(e){ return ''; }
}
function renderProductUpdates(){
  const box=document.getElementById('product-updates-list');
  const count=document.getElementById('product-updates-count');
  if(!box) return;
  const active=PRODUCT_UPDATES.filter(x=>x.active!==false);
  if(count) count.textContent = `${active.length} new`;
  if(!active.length){ box.innerHTML='<div class="empty-row">🎉 No new updates right now.</div>'; return; }
  box.innerHTML=active.slice(0,8).map(u=>`<div style="padding:12px 0;border-bottom:1px solid var(--border);display:flex;gap:12px;align-items:flex-start;">
    <div style="font-size:20px;line-height:1;">${u.type==='feature'?'✨':u.type==='important'?'⚠️':'📢'}</div>
    <div style="flex:1;min-width:0;"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;"><strong>${updateTextSafe(u.title||'New update')}</strong>${u.version?`<span class="pill" style="font-size:10px;">${updateTextSafe(u.version)}</span>`:''}</div>
    <div style="font-size:13px;color:var(--ink-soft);margin-top:4px;white-space:pre-wrap;">${updateTextSafe(u.message||'')}</div>
    <div style="font-size:11px;color:var(--ink-soft);margin-top:6px;">${formatUpdateDate(u.createdAt)}</div></div></div>`).join('');
}
function handleProductUpdates(snap){
  if(REMOTE_SYSTEM_CONFIG.announcementsEnabled===false){ PRODUCT_UPDATES=[]; renderProductUpdates(); return; }
  const next=snap.docs.map(d=>({id:d.id,...d.data()})).filter(x=>x.active!==false).sort((a,b)=>{
    const ta=a.createdAt&&typeof a.createdAt.toMillis==='function'?a.createdAt.toMillis():new Date(a.createdAt||0).getTime();
    const tb=b.createdAt&&typeof b.createdAt.toMillis==='function'?b.createdAt.toMillis():new Date(b.createdAt||0).getTime();
    return tb-ta;
  });
  const oldIds=new Set(PRODUCT_UPDATES.map(x=>x.id));
  const newItems=next.filter(x=>!oldIds.has(x.id));
  PRODUCT_UPDATES=next;
  renderProductUpdates();
  if(newItems.length && PRODUCT_UPDATES.length>0){
    const newest=newItems[0];
    if(!PRODUCT_UPDATE_SEEN.has(newest.id)){
      PRODUCT_UPDATE_SEEN.add(newest.id);
      showToast(`📢 ${newest.title||'New update available'}`,'ok');
    }
  }
}
async function fbLoadProductUpdatesOnce(mod){
  const updatesRef=mod.collection(_fb.db,'updates');
  const updatesQuery=mod.query(updatesRef,mod.where('active','==',true));
  const snap=await mod.getDocs(updatesQuery);
  handleProductUpdates(snap);
  return snap;
}
function fbAttachProductUpdates(mod){
  try{
    if(REMOTE_SYSTEM_CONFIG.announcementsEnabled===false){ PRODUCT_UPDATES=[]; renderProductUpdates(); return; }
    if(_fbUnsub.updates) _fbUnsub.updates();
    const updatesRef=mod.collection(_fb.db,'updates');
    // Keep the query deliberately simple: only filter on the indexed `active`
    // field and sort client-side. This avoids a composite-index dependency.
    const updatesQuery=mod.query(updatesRef,mod.where('active','==',true));

    // Explicitly fetch once before relying on the realtime stream. This fixes
    // the dashboard staying on “Loading updates…” while the initial listener
    // is delayed by network/App Check startup.
    fbLoadProductUpdatesOnce(mod).catch(err=>{
      console.error('Initial updates load failed',err);
      const box=document.getElementById('product-updates-list');
      if(box) box.innerHTML='<div class="empty-row">Could not load announcements. Please refresh and try again.</div>';
    });

    _fbUnsub.updates=mod.onSnapshot(updatesQuery,handleProductUpdates,err=>{
      console.error('updates listener error',err);
      // Retry a direct read when the realtime stream fails transiently.
      fbLoadProductUpdatesOnce(mod).catch(retryErr=>{
        console.error('Updates retry failed',retryErr);
        const box=document.getElementById('product-updates-list');
        if(box) box.innerHTML='<div class="empty-row">Updates are temporarily unavailable. Please refresh and try again.</div>';
      });
    });
  }catch(e){
    console.error('Could not attach updates listener',e);
    const box=document.getElementById('product-updates-list');
    if(box) box.innerHTML='<div class="empty-row">Could not load announcements. Please refresh and try again.</div>';
  }
}

function fbMarkListenerHealthy(generation){
  if(generation!==_fbListenerGeneration) return;
  // Do not cancel a retry timer here: another collection listener may have
  // failed while this listener is still receiving snapshots.
  _fbListenerRetryDelay=1000;
}
function fbScheduleListenerReconnect(uid,generation,err){
  if(generation!==_fbListenerGeneration) return;
  console.error('Firestore realtime listener failed; reconnect scheduled',err);
  fbSetStatus('err','Realtime connection interrupted; reconnecting automatically…');
  if(_fbListenerRetryTimer) return;
  const delay=_fbListenerRetryDelay;
  _fbListenerRetryDelay=Math.min(_fbListenerRetryDelay*2,FB_LISTENER_MAX_RETRY_MS);
  _fbListenerRetryTimer=setTimeout(()=>{
    _fbListenerRetryTimer=null;
    if(generation!==_fbListenerGeneration) return;
    if(_fb.auth?.currentUser?.uid!==uid) return;
    if(navigator.onLine===false){
      fbScheduleListenerReconnect(uid,generation,new Error('Device is offline'));
      return;
    }
    fbAttachListeners(uid);
  },delay);
}
function fbAttachListeners(uid){
  const mod=_fb.mod; fbDetachListeners();
  const generation=_fbListenerGeneration;
  const custCol=mod.collection(_fb.db,'businesses',uid,'customers');
  const svcCol=mod.collection(_fb.db,'businesses',uid,'services');
  const metaRef=mod.doc(_fb.db,'businesses',uid);
  _fbUnsub.customers=mod.onSnapshot(custCol,async snap=>{
    fbMarkListenerHealthy(generation);
    _fbApplyingRemote=true; let changed=false;
    snap.docChanges().forEach(ch=>{
      const id=ch.doc.id, local=CUSTOMERS.find(c=>c.id===id);
      if(ch.type==='removed'){
        const last=_fbLastPushed.customers.get(id); const current=local?JSON.stringify(sanitizeCloudRecord('customers',local)):null;
        // Never delete a local record merely because it is absent from the
        // remote snapshot. On first connection the cloud may be empty while
        // this device still has unsynced local data. Only acknowledge a remote
        // deletion when we previously knew the record was synced.
        if(local && last && current===last){ CUSTOMERS=CUSTOMERS.filter(c=>c.id!==id); changed=true; }
      }else{
        const raw=normalizeCloudRecord(ch.doc.data());
        const data=window.__normalizeCloudCustomer ? window.__normalizeCloudCustomer(raw) : raw;
        if(data){
          if(!local||remoteIsNewer(local,data)){
            const idx=CUSTOMERS.findIndex(c=>c.id===id);
            if(idx>=0) CUSTOMERS[idx]=mergeRemoteCustomer(CUSTOMERS[idx],data); else CUSTOMERS.push(data);
            changed=true;
          }
        } else {
          // Ignore malformed legacy documents without flooding the console.
          // The local record remains authoritative and can be pushed back in
          // the normalized production schema.
          if(!_fbLegacyWarned.customers.has(id)){ _fbLegacyWarned.customers.add(id); console.warn('Ignoring malformed legacy customer snapshot', id); }
        }
      }
    });
    if(changed) await sset(KEY.CUSTOMERS,CUSTOMERS);
    const validRemoteCustomers = snap.docs.map(d=>{ const raw=normalizeCloudRecord(d.data()); const data=window.__normalizeCloudCustomer ? window.__normalizeCloudCustomer(raw) : raw; return data ? [d.id,canonicalCloudRecord('customers',data)] : null; }).filter(Boolean);
    _fbLastPushed.customers=new Map(validRemoteCustomers);
    _fbApplyingRemote=false; rebuildIndexes();
    const activePage=document.querySelector('.page.active'); if(activePage) showPage(activePage.dataset.page);
    const pendingCustomers=CUSTOMERS.some(r=>_fbLastPushed.customers.get(r.id)!==canonicalCloudRecord('customers',r));
    if(changed||pendingCustomers) markCloudSyncDirty('customers');
  },err=>fbScheduleListenerReconnect(uid,generation,err));
  _fbUnsub.services=mod.onSnapshot(svcCol,async snap=>{
    fbMarkListenerHealthy(generation);
    _fbApplyingRemote=true; let changed=false;
    snap.docChanges().forEach(ch=>{
      const id=ch.doc.id, local=SERVICES.find(x=>x.id===id);
      if(ch.type==='removed'){
        const last=_fbLastPushed.services.get(id); const current=local?JSON.stringify(local):null;
        // Same first-connection protection as customers: a missing remote
        // document is not evidence that an unsynced local document was deleted.
        if(local && last && current===last){ SERVICES=SERVICES.filter(x=>x.id!==id); changed=true; }
      }else{
        const raw=normalizeCloudRecord(ch.doc.data());
        const data=window.__normalizeCloudService ? window.__normalizeCloudService(raw) : raw;
        if(data){
          if(!local||remoteIsNewer(local,data)){
            const idx=SERVICES.findIndex(x=>x.id===id);
            if(idx>=0) SERVICES[idx]=data; else SERVICES.push(data);
            changed=true;
          }
        } else if(!_fbLegacyWarned.services.has(id)){ _fbLegacyWarned.services.add(id); console.warn('Ignoring malformed legacy service snapshot', id); }
      }
    });
    if(changed) await sset(KEY.SERVICES,SERVICES);
    const validRemoteServices = snap.docs.map(d=>{ const raw=normalizeCloudRecord(d.data()); const data=window.__normalizeCloudService ? window.__normalizeCloudService(raw) : raw; return data ? [d.id,canonicalCloudRecord('services',data)] : null; }).filter(Boolean);
    _fbLastPushed.services=new Map(validRemoteServices);
    _fbApplyingRemote=false; rebuildIndexes();
    const activePage=document.querySelector('.page.active'); if(activePage) showPage(activePage.dataset.page);
    const pendingServices=SERVICES.some(r=>_fbLastPushed.services.get(r.id)!==canonicalCloudRecord('services',r));
    if(changed||pendingServices) markCloudSyncDirty('services');
  },err=>fbScheduleListenerReconnect(uid,generation,err));
  _fbUnsub.meta=mod.onSnapshot(metaRef,async snap=>{
    fbMarkListenerHealthy(generation);
    if(!snap.exists()) return; const data=normalizeCloudRecord(snap.data()); _fbApplyingRemote=true;
    if(data.biz && Number(data.updatedAt||0)>=Number(BIZ.updatedAt||0)){ BIZ=Object.assign({},data.biz,{updatedAt:Number(data.updatedAt)||Date.now()}); await sset(KEY.BIZ,BIZ); if(document.getElementById('biz-name')) loadSettingsForm(); }
    if(data.receiptSeq!=null){ RECEIPT_SEQ=Math.max(RECEIPT_SEQ,Number(data.receiptSeq)||0); await sset(KEY.RECEIPT_SEQ,RECEIPT_SEQ); }
    if(data.customerSeq!=null){ CUSTOMER_SEQ=Math.max(CUSTOMER_SEQ,Number(data.customerSeq)||0); await sset(KEY.CUSTOMER_SEQ,CUSTOMER_SEQ); }
    if(data.serviceSeq!=null){ SERVICE_SEQ=Math.max(SERVICE_SEQ,Number(data.serviceSeq)||0); await sset(KEY.SERVICE_SEQ,SERVICE_SEQ); }
    _fbApplyingRemote=false;
  },err=>fbScheduleListenerReconnect(uid,generation,err));
}
function fbDetachListeners(){
  _fbListenerGeneration++;
  if(_fbListenerRetryTimer){ clearTimeout(_fbListenerRetryTimer); _fbListenerRetryTimer=null; }
  if(_fbUnsub.customers) _fbUnsub.customers();
  if(_fbUnsub.services) _fbUnsub.services();
  if(_fbUnsub.meta) _fbUnsub.meta();
  if(_fbUnsub.updates) _fbUnsub.updates();
  _fbUnsub = { customers:null, services:null, meta:null, updates:null };
}

async function fbConnectWithConfig(config){
  const mod = await fbLoadSdk();
  if(!_fb.app){
    _fb.app = mod.initializeApp(config);
    _fb.auth = mod.getAuth(_fb.app);
    try{ await mod.setPersistence(_fb.auth, mod.browserLocalPersistence); }catch(e){ /* non-fatal */ }
    // Firestore persistence intentionally disabled for this production migration.
    // The app's own IndexedDB remains the local source of truth; Firestore is online sync only.

    mod.onAuthStateChanged(_fb.auth, async user=>{
      _authUser = user || null;
      setStorageUser(user ? user.uid : null);
      if(user && !user.emailVerified){
        try{ await _fb.mod.signOut(_fb.auth); }catch(e){ console.warn('Unverified session sign-out failed:',e); }
        _authUser=null;
        setStorageUser(null);
        stopCloudAutoSync();
        fbDetachListeners();
        fbSetStatus('off','');
        const appEl=document.getElementById('app');
        const loginEl=document.getElementById('login-screen');
        if(appEl){ appEl.classList.remove('app-visible'); appEl.style.setProperty('display','none','important'); delete appEl.dataset.booted; }
        if(loginEl){ loginEl.classList.remove('app-hidden'); loginEl.style.setProperty('display','flex','important'); } setLoginViewportLock(true);
        const verifyMsg=document.getElementById('login-error');
        if(verifyMsg){
          verifyMsg.textContent='Please verify your email address before using the app.';
          verifyMsg.style.display='block';
        }
        return;
      }
      if(user){
        // CRITICAL: Firebase Auth success must never be blocked by optional
        // Firestore/App Check/reCAPTCHA initialization. Open the local app
        // immediately after a verified Firebase session is established.
        // Cloud services are initialized afterwards as non-blocking work.
        try{
          const appEl=document.getElementById('app');
          // #app is hidden by CSS on first load, so its inline style is an
          // empty string. Checking only appEl.style.display therefore
          // incorrectly skipped boot() after a successful sign-in. Use the
          // computed display state instead.
          if(appEl && getComputedStyle(appEl).display==='none') await boot();
          else if(appEl && !appEl.dataset.booted) await boot();
          fbSetStatus('ok', 'Signed in as ' + user.email);
        }catch(e){
          console.error('Application boot failed after Firebase login', e);
          const errEl=document.getElementById('login-error');
          if(errEl){ errEl.textContent='Could not open the dashboard: '+(e?.message||'unknown error'); errEl.style.display='block'; }
          return;
        }
        try{
          await fbEnsureDataSdk();
          _fb.db = _fb.mod.getFirestore(_fb.app);
          // Initialize App Check BEFORE any Firestore listener. If App Check
          // enforcement is enabled, attaching listeners first can permanently
          // leave them in permission-denied state for this session.
          if(APP_CHECK_SITE_KEY && _fb.mod.initializeAppCheck && _fb.mod.ReCaptchaEnterpriseProvider && !_fb.appCheck){
            try{
              if(location.hostname==='localhost'||location.hostname==='127.0.0.1') self.FIREBASE_APPCHECK_DEBUG_TOKEN=true;
              _fb.appCheck=_fb.mod.initializeAppCheck(_fb.app,{provider:new _fb.mod.ReCaptchaEnterpriseProvider(APP_CHECK_SITE_KEY),isTokenAutoRefreshEnabled:true});
              if(_fb.mod.getToken) await Promise.race([_fb.mod.getToken(_fb.appCheck,false),new Promise((_,reject)=>setTimeout(()=>reject(new Error('App Check token timeout')),12000))]);
            }catch(e){ console.warn('App Check initialization skipped:', e); }
          }
          fbAttachProductUpdates(_fb.mod);
          await loadRemoteSystemConfig(_fb.mod);
          startCloudAutoSync();
          fbAttachListeners(user.uid);
        }catch(e){
          // Cloud sync is optional and must not hide the already-open app.
          console.error('Firebase cloud services unavailable after login', e);
          fbSetStatus('err','Cloud sync unavailable; local app remains available.');
        }
      }else{
        stopCloudAutoSync();
        _cloudSyncDirty.customers=false; _cloudSyncDirty.services=false; _cloudSyncDirty.meta=false;
        fbDetachListeners();
        if(_remoteSystemUnsub){ _remoteSystemUnsub(); _remoteSystemUnsub=null; }
        removeRemoteMaintenanceOverlay();
        fbSetStatus('off', '');
        const appEl=document.getElementById('app');
        const loginEl=document.getElementById('login-screen');
        if(appEl){ appEl.classList.remove('app-visible'); appEl.style.setProperty('display','none','important'); delete appEl.dataset.booted; }
        if(loginEl){ loginEl.classList.remove('app-hidden'); loginEl.style.setProperty('display','flex','important'); } setLoginViewportLock(true);
      }
    });
  }
  return mod;
}

window.CloudSync = {
  isConnected(){ return !!(_fb && _fb.auth && _fb.auth.currentUser); },
  notifyLocalChange(k, v){
    if(!window.CloudSync.isConnected() || _fbApplyingRemote) return;
    if(k===KEY.CUSTOMERS){ markCloudSyncDirty('customers'); enqueueCollectionDiff('customers',v).catch(console.error); }
    else if(k===KEY.SERVICES){ markCloudSyncDirty('services'); enqueueCollectionDiff('services',v).catch(console.error); }
    else if(k===KEY.BIZ || k===KEY.RECEIPT_SEQ || k===KEY.CUSTOMER_SEQ || k===KEY.SERVICE_SEQ) markCloudSyncDirty('meta');
    scheduleCloudSync(CLOUD_SYNC_DEBOUNCE_MS);
    // AUTH, LANG, THEME, CLOUD_CONFIG stay device-local by design and are never synced.
  },
  async saveConfigAndSignIn(){
    const email = (document.getElementById('cloud-email').value||'').trim();
    const password = document.getElementById('cloud-password').value;
    if(!email || !password){ showToast('Enter the Firebase owner email and password', 'err'); return; }
    fbSetStatus('busy', 'Connecting…');
    try{
      const mod = await fbConnectWithConfig(FIREBASE_AUTH_CONFIG);
      await mod.signInWithEmailAndPassword(_fb.auth, email, password);
      await sset(KEY.CLOUD_CONFIG, FIREBASE_AUTH_CONFIG);
      document.getElementById('cloud-password').value = '';
      showToast('Connected to cloud sync', 'ok');
    }catch(e){
      console.error(e);
      fbSetStatus('err', e && e.message ? e.message : String(e));
      showToast('Could not connect: ' + (e && e.message ? e.message : 'unknown error'), 'err');
    }
  },
  async createAccount(){
    showToast('Create or manage owner accounts in Firebase Authentication, not from this app.', 'err');
  },
  async pushAll(){
    if(!window.CloudSync.isConnected()) return false;
    markCloudSyncDirty('customers'); markCloudSyncDirty('services'); markCloudSyncDirty('meta');
    if(_cloudAutoSyncTimer){ clearTimeout(_cloudAutoSyncTimer); _cloudAutoSyncTimer=null; }
    // Do not report success merely because another auto-sync pass is running.
    // Wait for that pass, then flush again until all restored records are queued
    // and acknowledged, or return false so the UI can report pending sync.
    const deadline=Date.now()+90000;
    while(Date.now()<deadline){
      if(!window.CloudSync.isConnected() || navigator.onLine===false) return false;
      if(_cloudAutoSyncRunning){
        await new Promise(resolve=>setTimeout(resolve,100));
        continue;
      }
      const flushed=await fbFlushDirty();
      if(!flushed){
        await new Promise(resolve=>setTimeout(resolve,250));
        continue;
      }
      const queue=await loadCloudQueue();
      const uid=_fb?.auth?.currentUser?.uid;
      const pending=Object.values(queue).some(op=>op.uid===uid);
      const dirty=Object.values(_cloudSyncDirty).some(Boolean);
      if(!pending && !dirty && !_cloudAutoSyncRunning) return true;
      await new Promise(resolve=>setTimeout(resolve,150));
    }
    console.warn('Full cloud push did not finish before timeout; queued operations will retry automatically.');
    scheduleCloudSync(_cloudRetryDelay||1000);
    return false;
  },
  async disconnect(){
    if(_fb && _fb.auth && _fb.mod){ try{ await _fb.mod.signOut(_fb.auth); }catch(e){} }
    fbDetachListeners();
    try{ await idbDelete(KEY.CLOUD_CONFIG); }catch(e){}
    try{ localStorage.removeItem(KEY.CLOUD_CONFIG); }catch(e){}
    stopCloudAutoSync();
    _cloudSyncDirty.customers=false; _cloudSyncDirty.services=false; _cloudSyncDirty.meta=false;
    fbSetStatus('off', '');
    showToast('This device disconnected from cloud sync', 'ok');
  },
  async autoConnect(){
    let config = null;
    try{ config = await sget(KEY.CLOUD_CONFIG, null); }catch(e){}
    if(!config) return;
    fbSetStatus('busy', 'Reconnecting to cloud…');
    try{ await fbConnectWithConfig(config); }
    catch(e){ console.error('Auto-connect failed', e); fbSetStatus('err', 'Could not reconnect: ' + (e && e.message ? e.message : e)); }
  }
};

// V32 global UI API bridge. The app is an ES module, while legacy inline
// handlers in generated HTML run in window scope. This bridge exposes the UI
// API and replays any click that happened while the module was starting.
// IMPORTANT: Firebase Authentication is not modified here.
window.__DE_APP_STATE = window.__DE_APP_STATE || {};
window.__DE_APP_STATE.customers = CUSTOMERS;
window.__DE_APP_STATE.services = SERVICES;
window.__DE_APP_API = {
  handleLogin, handleSignup, showLoginMode, sendLoginReset, setLang, openCommandPalette, toggleTheme, showPage, debounce, setPaymentStatusManual,
  logout, openCustomerModal, renderCustomers, renderServices, openServiceModal, openUserProfile, saveUserProfile,
  renderReports, exportReportCSV, changePassword, forceUppercase, saveBizDetails, renderCustomerFeedback, renderCustomerReceiptMessages,
  downloadBackup, restoreBackup, closeModal, restrictDigits, handlePhotoUpload,
  handleDocUpload, saveCustomer, saveService, onServiceCustomerChange, addServiceItemRow,
  removeServiceItemRow, updateServiceItemField, updateServiceItemAmount, updateInvoiceSummary, updatePaymentDuePreview, printReceiptA4, markDuplicate, updateReceiptStatuses,
  renderCmdkResults, cmdkKeydown, cmdkGo, viewCustomer, quickInvoiceForCustomer, quickServiceTemplate, addQuickServiceTemplate,
  copyCustomerMobile, deleteCustomer, duplicateService, deleteService, smartAutoFillCustomer, handleVaultUpload, renderVaultPendingDocs, removeVaultDocument, downloadVaultDocument, handleProfileImageUpload, clearProfileImage,
  openReceipt, escAttr, refreshDashboardNow, exportDashboardSummary
};
Object.assign(window, window.__DE_APP_API);
// Replace any temporary bridge proxies with the real module functions.
for (const __n of Object.keys(window.__DE_APP_API)) {
  if (typeof window.__DE_APP_API[__n] === 'function') window[__n] = window.__DE_APP_API[__n];
}
Object.defineProperties(window, {
  CUSTOMERS: { configurable: true, get: () => CUSTOMERS, set: v => { CUSTOMERS = v; window.__DE_APP_STATE.customers = v; rebuildIndexes(); } },
  SERVICES: { configurable: true, get: () => SERVICES, set: v => { SERVICES = v; window.__DE_APP_STATE.services = v; rebuildIndexes(); } }
});
// Keep state mirrors current after internal reassignment.
function syncGlobalAppState(){
  window.__DE_APP_STATE.customers = CUSTOMERS;
  window.__DE_APP_STATE.services = SERVICES;
}
syncGlobalAppState();
if (Array.isArray(window.__DE_APP_QUEUE) && window.__DE_APP_QUEUE.length) {
  const queued = window.__DE_APP_QUEUE.splice(0);
  for (const call of queued) {
    try { const fn = window.__DE_APP_API[call.name]; if (typeof fn === 'function') fn(...call.args); }
    catch (e) { console.error('Queued UI action failed:', call.name, e); }
  }
}
function drainDeferredUIQueue(){
  if(!Array.isArray(window.__DE_APP_QUEUE) || !window.__DE_APP_QUEUE.length) return;
  const queued=window.__DE_APP_QUEUE.splice(0);
  for(const call of queued){
    try{ const fn=window.__DE_APP_API[call.name]; if(typeof fn==='function') fn(...call.args); else window.__DE_APP_QUEUE.push(call); }
    catch(e){ console.error('Queued UI action failed:',call.name,e); }
  }
}
setTimeout(drainDeferredUIQueue,0);
window.addEventListener('load',()=>setTimeout(drainDeferredUIQueue,0));

// Silently try to restore a previous connection once the page (and the
// storage helpers defined earlier in this file) are ready.
window.addEventListener('DOMContentLoaded', ()=>{ setTimeout(()=>window.CloudSync.autoConnect(), 300); });
// Best-effort flush when the tab becomes visible again. Browsers may throttle
// timers in background tabs, so this closes the gap without changing auth.
document.addEventListener('visibilitychange', ()=>{
  if(document.visibilityState==='visible' && window.CloudSync && window.CloudSync.isConnected()){
    markCloudSyncDirty('customers'); markCloudSyncDirty('services'); markCloudSyncDirty('meta');
    scheduleCloudSync(10);
  }
});
window.addEventListener('offline', ()=>{
  if(window.CloudSync && window.CloudSync.isConnected()) fbSetStatus('busy','Offline — changes are being kept on this device');
});
window.addEventListener('online', ()=>{
  if(window.CloudSync && window.CloudSync.isConnected()){
    markCloudSyncDirty('customers'); markCloudSyncDirty('services'); markCloudSyncDirty('meta');
    _cloudRetryDelay=1000;
    scheduleCloudSync(10);
    const uid=_fb.auth?.currentUser?.uid;
    if(uid && (!_fbUnsub.customers || !_fbUnsub.services || !_fbUnsub.meta)) fbAttachListeners(uid);
  }
});
