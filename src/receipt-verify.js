import './receipt-verify.css';
import { initializeApp } from 'firebase/app';
import { getFirestore, doc, getDoc, onSnapshot, setDoc, collection, addDoc, serverTimestamp } from 'firebase/firestore';
import { initializeAppCheck, ReCaptchaEnterpriseProvider, getToken } from 'firebase/app-check';

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || 'AIzaSyDpFC_CFAVpDQsiWny8NUKzdCQMPhPA2cw',
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || 'digital-empire-service-c-ddcbb.firebaseapp.com',
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || 'digital-empire-service-c-ddcbb',
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || 'digital-empire-service-c-ddcbb.firebasestorage.app',
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '201622908398',
  appId: import.meta.env.VITE_FIREBASE_APP_ID || '1:201622908398:web:33d4f86bd112eaf74032ff',
};

const APP_CHECK_SITE_KEY = import.meta.env.VITE_FIREBASE_APP_CHECK_SITE_KEY || '';
const root = document.getElementById('app');
const toast = document.getElementById('toast');
const params = new URLSearchParams(window.location.search);
const uid = params.get('uid');
const token = params.get('token');
let latestData = null;
let unsubscribe = null;
let toastTimer = null;
let feedbackOpen = false;
let feedbackSubmitted = false;
let feedbackStatusSubmitted = false;
let feedbackStatusUnsubscribe = null;
let expiryTimer = null;

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[ch]));
}
function showError(message, detail = '') {
  if (!root) return;
  root.innerHTML = `<div class="error-state"><div class="error-icon" aria-hidden="true">!</div><strong>${esc(message)}</strong>${detail ? `<div class="error-detail">${esc(detail)}</div>` : ''}<div class="actions" style="max-width:420px;margin:20px auto 0"><button class="btn primary" type="button" data-action="retry">Try again</button></div></div>`;
  bindActions();
}
function awaitWithTimeout(promise, ms, message) {
  return Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error(message)), ms))]);
}
function showToast(message) {
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 1800);
}
function asDate(value) {
  try {
    if (!value) return null;
    const d = typeof value?.toDate === 'function' ? value.toDate() : new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  } catch { return null; }
}
function formatUpdatedAt(value) {
  const d = asDate(value);
  if (!d) return 'Live';
  return new Intl.DateTimeFormat(undefined, { day:'2-digit', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' }).format(d);
}
function relativeUpdatedAt(value) {
  const d = asDate(value);
  if (!d) return 'Live';
  const diff = Math.max(0, Date.now() - d.getTime());
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} hr ago`;
  const days = Math.floor(hours / 24);
  return `${days} day${days === 1 ? '' : 's'} ago`;
}
function paymentClass(payment) {
  const p = String(payment || '').toLowerCase();
  if (['paid','completed','success','successful'].includes(p)) return 'paid';
  if (['pending','unpaid','due'].includes(p)) return 'pending';
  return 'other';
}
function statusInfo(status) {
  if (status === 'Completed') return { icon:'✓', message:'Your service has been completed successfully.', next:'Service completed. Please keep this receipt for your records.', step:3 };
  if (status === 'Processing') return { icon:'↻', message:'Your service is currently being processed.', next:'Processing is in progress. The status will update automatically.', step:2 };
  return { icon:'•', message:'Your service request has been received and is awaiting processing.', next:'Your request is pending. This page will update when the status changes.', step:1 };
}
function timeline(status) {
  const current = statusInfo(status).step;
  const items = [
    ['Received','Request recorded'],
    ['Processing','Service in progress'],
    ['Completed','Service completed'],
  ];
  return items.map(([title,text], i) => {
    const level = i + 1;
    const active = level <= current ? ' active' : '';
    const cur = level === current ? ' current' : '';
    return `<div class="step${active}${cur}"><div class="step-dot">${level <= current ? '✓' : level}</div><div class="step-title">${title}</div><div class="step-text">${text}</div></div>`;
  }).join('');
}

function feedbackStorageKey() {
  return uid && token ? `de_feedback_submitted:${uid}:${token}` : '';
}
function feedbackWasSubmittedLocally() {
  const key = feedbackStorageKey();
  try { return key ? localStorage.getItem(key) === '1' : false; } catch { return false; }
}
function markFeedbackSubmitted() {
  const key = feedbackStorageKey();
  try { if (key) localStorage.setItem(key, '1'); } catch {}
  feedbackSubmitted = true;
}
function closeFeedback() {
  document.getElementById('feedback-modal')?.remove();
  feedbackOpen = false;
}
function feedbackStars(selected = 0) {
  return [1,2,3,4,5].map(n => `<button type="button" class="feedback-star${n <= selected ? ' selected' : ''}" data-rating="${n}" aria-label="Rate ${n} out of 5">★</button>`).join('');
}
function openFeedbackPopup() {
  if (feedbackOpen || feedbackSubmitted || feedbackWasSubmittedLocally() || !latestData || String(latestData.status) !== 'Completed') return;
  feedbackOpen = true;
  const existing = document.getElementById('feedback-modal');
  if (existing) existing.remove();
  document.body.insertAdjacentHTML('beforeend', `
    <div class="feedback-backdrop" id="feedback-modal" role="dialog" aria-modal="true" aria-labelledby="feedback-title">
      <div class="feedback-modal">
        <button class="feedback-close" type="button" data-feedback="close" aria-label="Close feedback">×</button>
        <div class="feedback-badge">✓ Service completed</div>
        <div class="feedback-icon" aria-hidden="true">★</div>
        <h2 id="feedback-title">How was your experience?</h2>
        <p class="feedback-subtitle">Your feedback helps Digital Empire Service Center improve its service.</p>
        <div class="feedback-rating-label">Please rate your experience <span>* Required</span></div>
        <div class="feedback-stars" id="feedback-stars" role="radiogroup" aria-label="Service rating">${feedbackStars()}</div>
        <div class="feedback-rating-hint" id="feedback-rating-hint">Select a rating from 1 to 5 stars.</div>
        <label class="feedback-comment-label" for="feedback-comment">Comment <span>Optional</span></label>
        <textarea id="feedback-comment" maxlength="1000" placeholder="Tell us what you liked or what we can improve…"></textarea>
        <div class="feedback-error" id="feedback-error" role="alert"></div>
        <button class="feedback-submit" type="button" data-feedback="submit" disabled>Submit feedback</button>
        <div class="feedback-receipt">Receipt: <strong>${esc(latestData.receiptNo || '—')}</strong></div>
      </div>
    </div>`);
  let rating = 0;
  const stars = document.getElementById('feedback-stars');
  const hint = document.getElementById('feedback-rating-hint');
  const submit = document.querySelector('#feedback-modal [data-feedback="submit"]');
  const error = document.getElementById('feedback-error');
  stars?.addEventListener('click', e => {
    const btn = e.target.closest('[data-rating]');
    if (!btn) return;
    rating = Number(btn.dataset.rating) || 0;
    stars.innerHTML = feedbackStars(rating);
    hint.textContent = `${rating}/5 — ${['','Very poor','Needs improvement','Okay','Good','Excellent'][rating]}`;
    submit.disabled = rating < 1;
    error.textContent = '';
  });
  document.getElementById('feedback-modal')?.addEventListener('click', e => { if (e.target.id === 'feedback-modal') return; if (e.target.closest('[data-feedback="close"]')) closeFeedback(); });
  submit?.addEventListener('click', async () => {
    if (rating < 1 || rating > 5) { error.textContent = 'Please select a star rating before submitting.'; return; }
    submit.disabled = true; submit.textContent = 'Submitting…'; error.textContent = '';
    try {
      const app = window.__DE_FB_APP;
      const db = app?.db;
      if (!db) throw new Error('Feedback service is not ready. Please try again.');
      const ref = doc(db, 'receiptFeedback', uid, 'responses', token);
      await setDoc(ref, {
        receiptNo: String(latestData.receiptNo || ''),
        service: String(latestData.service || 'Service'),
        rating,
        comment: String(document.getElementById('feedback-comment')?.value || '').trim().slice(0,1000),
        submittedAt: serverTimestamp()
      }, { merge: false });
      const statusRef = doc(db, 'receiptFeedbackStatus', uid, 'responses', token);
      await setDoc(statusRef, { submittedAt: serverTimestamp() }, { merge: false });
      markFeedbackSubmitted();
      feedbackStatusSubmitted = true;
      document.querySelector('#feedback-modal .feedback-modal').innerHTML = `<div class="feedback-success-icon">✓</div><h2>Thank you!</h2><p class="feedback-subtitle">Your feedback has been submitted successfully. We appreciate your time.</p><button class="feedback-submit" type="button" data-feedback="done">Done</button>`;
      document.querySelector('#feedback-modal [data-feedback="done"]')?.addEventListener('click', closeFeedback);
    } catch (e) {
      console.error('Feedback submission failed:', e);
      submit.disabled = false; submit.textContent = 'Submit feedback';
      error.textContent = e?.code === 'permission-denied' ? 'Feedback could not be submitted for this receipt.' : (e?.message || 'Unable to submit feedback. Please try again.');
    }
  });
}
function qrIsExpired(data = latestData) {
  if (!data) return false;
  if (feedbackStatusSubmitted || feedbackSubmitted) return true;
  if (String(data.status || '') !== 'Completed') return false;
  const expiresAt = asDate(data.qrExpiresAt);
  return !!expiresAt && Date.now() >= expiresAt.getTime();
}
function renderExpired() {
  if (!root) return;
  const receiptNo = String(latestData?.receiptNo || 'Receipt');
  document.title = `${receiptNo} — QR Expired`;
  const heroStatus = document.getElementById('hero-status');
  if (heroStatus) heroStatus.innerHTML = `<div class="hero-status expired" aria-label="Receipt verification expired"><div class="hero-status-kicker">Receipt verification</div><div class="hero-status-row"><div class="hero-status-main"><div class="hero-status-value">Expired</div><div class="hero-status-message">This receipt QR verification has expired.</div></div></div></div>`;
  root.innerHTML = `<div class="error-state" style="max-width:680px"><div class="error-icon" aria-hidden="true">✓</div><strong>Receipt QR expired</strong><div class="error-detail">This QR code is no longer active because the service was completed and the verification window has ended, or feedback was already submitted.</div><div class="error-detail" style="margin-top:8px">Receipt: <strong>${esc(receiptNo)}</strong></div></div>`;
  try { unsubscribe?.(); } catch {};
  try { feedbackStatusUnsubscribe?.(); } catch {};
  unsubscribe = null; feedbackStatusUnsubscribe = null;
}
function scheduleQrExpiry(data) {
  clearTimeout(expiryTimer);
  expiryTimer = null;
  if (feedbackStatusSubmitted || feedbackSubmitted || String(data?.status || '') !== 'Completed') return;
  const d = asDate(data?.qrExpiresAt);
  if (!d) return;
  const delay = Math.max(0, d.getTime() - Date.now());
  expiryTimer = setTimeout(() => { if (qrIsExpired()) renderExpired(); }, Math.min(delay + 50, 2147483647));
}
async function loadFeedbackStatus(db) {
  if (!uid || !token || !db) return;
  const statusRef = doc(db, 'receiptFeedbackStatus', uid, 'responses', token);
  try {
    const snap = await getDoc(statusRef);
    feedbackStatusSubmitted = snap.exists();
  } catch (e) {
    console.warn('QR feedback status check failed:', e);
  }
  try { feedbackStatusUnsubscribe?.(); } catch {}
  feedbackStatusUnsubscribe = onSnapshot(statusRef, snap => {
    feedbackStatusSubmitted = snap.exists();
    if (feedbackStatusSubmitted && latestData) renderExpired();
  }, e => console.warn('QR feedback status listener failed:', e));
}

function maybeOpenFeedback() {
  if (String(latestData?.status || '') === 'Completed') setTimeout(openFeedbackPopup, 650);
}

function render(data) {
  if (!root) return;
  latestData = data || {};
  if (qrIsExpired(latestData)) { renderExpired(); return; }
  scheduleQrExpiry(latestData);
  const raw = String(latestData.status || 'Pending');
  const status = ['Completed','Processing','Pending'].includes(raw) ? raw : 'Pending';
  const info = statusInfo(status);
  const payment = String(latestData.paymentStatus || 'Pending');
  const paymentCls = paymentClass(payment);
  const updated = formatUpdatedAt(latestData.updatedAt);
  const relative = relativeUpdatedAt(latestData.updatedAt);
  document.title = `${latestData.receiptNo || 'Receipt'} — Digital Empire Service Center`;

  const heroStatus = document.getElementById('hero-status');
  if (heroStatus) heroStatus.innerHTML = `
    <div class="hero-status ${status.toLowerCase()}" aria-label="Current service status">
      <div class="hero-status-kicker">Current service status</div>
      <div class="hero-status-row">
        <span class="hero-status-orb" aria-hidden="true"></span>
        <div class="hero-status-main">
          <div class="hero-status-value">${esc(status)}</div>
          <div class="hero-status-message">${esc(info.message)}</div>
          <div class="hero-live-row"><span class="hero-live-dot" aria-hidden="true"></span> Live status</div>
        </div>
        <div class="hero-updated"><span>Last updated</span><strong>${esc(relative)}</strong><span class="hero-updated-full">${esc(updated)}</span></div>
      </div>
    </div>`;

  root.innerHTML = `
    <div class="section-head"><h2>Receipt information</h2><span>Official record</span></div>
    <div class="details">
      <div class="detail">
        <div class="label">Receipt number</div>
        <div class="receipt-value"><div class="value mono" id="receiptNo">${esc(latestData.receiptNo || '—')}</div><button class="copy-btn" type="button" data-action="copy" aria-label="Copy receipt number">Copy</button></div>
      </div>
      <div class="detail">
        <div class="label">Service date</div>
        <div class="value mono">${esc(latestData.date || '—')}</div>
      </div>
      <div class="detail full">
        <div class="label">Service</div>
        <div class="value service-value">${esc(latestData.service || '—')}</div>
      </div>
      <div class="detail full">
        <div class="label">Payment status</div>
        <div class="payment-badge ${paymentCls}"><i aria-hidden="true"></i>${esc(payment)}</div>
      </div>
    </div>

    <div class="section-head"><h2>Service progress</h2><span>Live workflow</span></div>
    <div class="timeline-wrap">
      <div class="timeline" aria-label="Service progress">${timeline(status)}</div>
      <div class="next-step"><strong>${esc(info.next.split('.')[0])}.</strong>${esc(info.next.includes('.') ? info.next.slice(info.next.indexOf('.') + 1).trim() : '')}</div>
    </div>

    <div class="actions">
      <button class="btn primary" type="button" data-action="share"><span class="btn-icon">↗</span>Share verification</button>
      <button class="btn" type="button" data-action="print">Print</button>
      <button class="btn" type="button" data-action="refresh">Refresh</button>
    </div>

    <div class="help">
      <div class="help-icon" aria-hidden="true">?</div>
      <div class="help-copy"><strong>Need help with this receipt?</strong></div>
      <div class="help-form" id="receipt-help-form">
        <textarea id="receipt-help-message" maxlength="1000" placeholder="Type your message about this receipt…" aria-label="Message about this receipt"></textarea>
        <div class="help-form-footer"><span id="receipt-help-count">0 / 1000</span><button class="btn primary" type="button" data-action="send-help">Send message</button></div>
        <div class="help-form-status" id="receipt-help-status" role="status"></div>
      </div>
    </div>`;
  bindActions();
  maybeOpenFeedback();
}
async function copyReceipt() {
  const value = String(latestData?.receiptNo || '').trim();
  if (!value) return;
  try { await navigator.clipboard.writeText(value); showToast('Receipt number copied'); }
  catch { showToast('Copy is not available on this browser'); }
}
async function sharePage() {
  const title = `Receipt ${latestData?.receiptNo || ''}`.trim();
  const text = `Digital Empire Service Center — ${latestData?.service || 'Service'} — Status: ${latestData?.status || 'Pending'}`;
  try {
    if (navigator.share) await navigator.share({ title, text, url: window.location.href });
    else { await navigator.clipboard.writeText(window.location.href); showToast('Verification link copied'); }
  } catch (error) {
    if (error?.name !== 'AbortError') showToast('Unable to share right now');
  }
}
async function sendReceiptMessage() {
  const field = document.getElementById('receipt-help-message');
  const status = document.getElementById('receipt-help-status');
  const btn = document.querySelector('[data-action="send-help"]');
  const message = String(field?.value || '').trim();
  if (!message) { if (status) status.textContent = 'Please type your message first.'; return; }
  if (message.length < 3) { if (status) status.textContent = 'Please enter at least 3 characters.'; return; }
  if (!uid || !token || !latestData) return;
  const app = window.__DE_FB_APP;
  const db = app?.db;
  if (!db) { if (status) status.textContent = 'Message service is not ready. Please try again.'; return; }
  if (btn) { btn.disabled = true; btn.textContent = 'Sending…'; }
  if (status) status.textContent = '';
  try {
    const messagesRef = collection(db, 'receiptMessages', uid, 'messages');
    await addDoc(messagesRef, {
      receiptToken: String(token),
      receiptNo: String(latestData.receiptNo || ''),
      service: String(latestData.service || 'Service'),
      message: message.slice(0, 1000),
      status: 'new',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp()
    });
    if (field) field.value = '';
    const count = document.getElementById('receipt-help-count');
    if (count) count.textContent = '0 / 1000';
    if (status) status.textContent = 'Message sent successfully. The service center will review it.';
    showToast('Message sent');
    if (btn) { btn.disabled = true; btn.textContent = 'Message sent'; }
  } catch (e) {
    console.error('Receipt message submission failed:', e);
    if (status) status.textContent = e?.code === 'permission-denied' ? 'This receipt cannot accept messages right now.' : 'Unable to send the message. Please try again.';
    if (btn) { btn.disabled = false; btn.textContent = 'Send message'; }
  }
}

function bindHelpCounter() {
  const field = document.getElementById('receipt-help-message');
  const count = document.getElementById('receipt-help-count');
  if (!field || !count) return;
  const update = () => { count.textContent = `${field.value.length} / 1000`; };
  field.addEventListener('input', update);
  update();
}

function bindActions() {
  if (!root) return;
  root.querySelectorAll('[data-action]').forEach(btn => btn.addEventListener('click', () => {
    const action = btn.dataset.action;
    if (action === 'copy') copyReceipt();
    if (action === 'share') sharePage();
    if (action === 'print') window.print();
    if (action === 'refresh' || action === 'retry') { showToast('Refreshing live status…'); window.location.reload(); }
    if (action === 'send-help') sendReceiptMessage();
  }));
  bindHelpCounter();
}

if (!uid || !token) {
  showError('This receipt verification QR is invalid or incomplete.', 'Please scan the original QR code printed on the receipt.');
} else {
  (async () => {
    try {
      const app = initializeApp(firebaseConfig);
      if (APP_CHECK_SITE_KEY) {
        try {
          const appCheck = initializeAppCheck(app, { provider: new ReCaptchaEnterpriseProvider(APP_CHECK_SITE_KEY), isTokenAutoRefreshEnabled: true });
          await awaitWithTimeout(getToken(appCheck, false), 12000, 'App Check verification timed out.');
        } catch (appCheckError) {
          console.warn('QR App Check unavailable; continuing with public Firestore read:', appCheckError);
        }
      }
      const db = getFirestore(app);
      window.__DE_FB_APP = { db };
      const ref = doc(db, 'publicReceiptStatus', uid, 'receipts', token);
      const first = await awaitWithTimeout(getDoc(ref), 15000, 'Firestore connection timed out.');
      if (!first.exists()) {
        showError('Receipt verification record was not found.', 'The QR may be old or the receipt has not been published yet.');
        return;
      }
      await loadFeedbackStatus(db);
      render(first.data());
      unsubscribe = onSnapshot(ref, snapshot => {
        if (!snapshot.exists()) {
          showError('Receipt verification record was not found.', 'The QR may be old or the receipt has not been published yet.');
          return;
        }
        render(snapshot.data());
      }, error => {
        console.error('QR live status Firestore error:', error);
        const code = error?.code || '';
        if (code === 'permission-denied') showError('Live status access was denied.', 'The verification service is temporarily unable to read this public receipt.');
        else if (code === 'failed-precondition') showError('Live status is temporarily unavailable.', 'Firestore reported a failed precondition.');
        else showError('Unable to load live receipt status.', 'Please check your internet connection and try again.');
      });
    } catch (error) {
      console.error('QR verification initialization error:', error);
      showError('Unable to initialize receipt verification.', error?.message || 'Unknown error');
    }
  })();
}
window.addEventListener('beforeunload', () => { try { unsubscribe?.(); } catch {} try { feedbackStatusUnsubscribe?.(); } catch {} clearTimeout(expiryTimer); });
