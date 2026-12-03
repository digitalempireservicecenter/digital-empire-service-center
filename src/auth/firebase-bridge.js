import { initializeApp } from 'firebase/app';
import { browserLocalPersistence, EmailAuthProvider, getAuth, onAuthStateChanged, reauthenticateWithCredential, setPersistence, signInWithEmailAndPassword, createUserWithEmailAndPassword, sendPasswordResetEmail, sendEmailVerification, signOut, updatePassword } from 'firebase/auth';
import { z } from 'zod';

const nonNegativeNumber = z.number().refine(Number.isFinite,{message:'Must be a finite number'}).min(0);
const optionalText = max => z.preprocess(v => (v == null ? undefined : String(v)), z.string().max(max).optional());
const optionalNumber = z.preprocess(v => {
  if(v == null || v === '') return undefined;
  if(v && typeof v.toMillis === 'function') return v.toMillis();
  const n = Number(v); return Number.isFinite(n) ? n : v;
}, z.number().finite().optional());
const requiredText = max => z.preprocess(v => (v == null ? '' : String(v)), z.string().min(1).max(max));
const serviceItemSchema = z.object({
  category:requiredText(200), name:optionalText(200), appno:optionalText(200),
  qty:nonNegativeNumber.max(100000), rate:nonNegativeNumber.max(100000000), gstRate:nonNegativeNumber.max(100),
  taxable:nonNegativeNumber.max(100000000), gst:nonNegativeNumber.max(100000000), amount:nonNegativeNumber.max(100000000),
}).strict();
const customerSchema = z.object({
  id:requiredText(100), name:requiredText(200), guardian:optionalText(200), mobile:optionalText(20), mobile2:optionalText(20),
  address:optionalText(500), village:optionalText(200), post:optionalText(200), tehsil:optionalText(200), district:optionalText(200), state:optionalText(200),
  pin:optionalText(10), gender:optionalText(30), regdate:optionalText(30), notes:optionalText(2000), createdAt:optionalNumber, updatedAt:optionalNumber, updatedBy:optionalText(200),
}).strict();
const serviceSchema = z.object({
  id:requiredText(100), customerId:requiredText(100), items:z.array(serviceItemSchema).max(100).optional(), category:optionalText(200), name:optionalText(200), appno:optionalText(200),
  taxable:nonNegativeNumber.max(100000000).optional(), gst:nonNegativeNumber.max(100000000).optional(), discountVal:nonNegativeNumber.max(100000000).optional(), discountType:z.enum(['pct','flat']).optional(), discount:nonNegativeNumber.max(100000000).optional(), amount:nonNegativeNumber.max(100000000).optional(),
  date:optionalText(30), expected:optionalText(30), followupDate:optionalText(30), followupNote:optionalText(160), paymode:optionalText(50), paystatus:optionalText(50), workstatus:optionalText(50), operator:optionalText(200), notes:optionalText(2000),
  createdAt:optionalNumber, receiptCreatedAt:optionalNumber, updatedAt:optionalNumber, updatedBy:optionalText(200), paidAmount:nonNegativeNumber.max(100000000).optional(), dueAmount:nonNegativeNumber.max(100000000).optional(), receiptNo:z.preprocess(v => v == null ? undefined : String(v), z.string().max(100).optional()),
}).strict();

const CUSTOMER_CLOUD_FIELDS = ['id','name','guardian','mobile','mobile2','address','village','post','tehsil','district','state','pin','gender','regdate','notes','createdAt','updatedAt','updatedBy'];
const SERVICE_CLOUD_FIELDS = ['id','customerId','items','category','name','appno','taxable','gst','discountVal','discountType','discount','amount','date','expected','followupDate','followupNote','paymode','paystatus','workstatus','operator','notes','createdAt','receiptCreatedAt','updatedAt','updatedBy','paidAmount','dueAmount','receiptNo'];
function pickCloudFields(value, fields){
  if(!value || typeof value !== 'object' || Array.isArray(value)) return value;
  const out={}; for(const key of fields){ if(Object.prototype.hasOwnProperty.call(value,key) && value[key] !== null) out[key]=value[key]; }
  return out;
}
function sanitizeCustomerForCloudValidation(value){ return pickCloudFields(value, CUSTOMER_CLOUD_FIELDS); }
function sanitizeServiceForCloudValidation(value){ return pickCloudFields(value, SERVICE_CLOUD_FIELDS); }

const FIREBASE_CONFIG = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || 'AIzaSyDpFC_CFAVpDQsiWny8NUKzdCQMPhPA2cw',
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || 'digital-empire-service-c-ddcbb.firebaseapp.com',
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || 'digital-empire-service-c-ddcbb',
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || 'digital-empire-service-c-ddcbb.firebasestorage.app',
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '201622908398',
  appId: import.meta.env.VITE_FIREBASE_APP_ID || '1:201622908398:web:33d4f86bd112eaf74032ff',
};

let dataModulesPromise = null;

// Auth is intentionally statically imported. Login is the critical path and
// must not depend on a second dynamic module request, browser cache state, or
// desktop-only module loading/CSP behavior. Firestore remains lazy-loaded.
const authModules = {
  initializeApp, browserLocalPersistence, EmailAuthProvider, getAuth,
  onAuthStateChanged, reauthenticateWithCredential, setPersistence,
  signInWithEmailAndPassword, createUserWithEmailAndPassword, sendPasswordResetEmail, sendEmailVerification, signOut, updatePassword
};
async function loadAuthModules(){ return authModules; }

async function loadDataModules(){
  if(!dataModulesPromise){
    dataModulesPromise = import('../data/firebase-data-modules.js').then(mod => ({
      collection: mod.collection, doc: mod.doc, getDoc: mod.getDoc, getDocs: mod.getDocs, getFirestore: mod.getFirestore, updateDoc: mod.updateDoc,
      onSnapshot: mod.onSnapshot, query: mod.query, where: mod.where, runTransaction: mod.runTransaction, setDoc: mod.setDoc,
      serverTimestamp: mod.serverTimestamp, writeBatch: mod.writeBatch,
      initializeAppCheck: mod.initializeAppCheck, ReCaptchaEnterpriseProvider: mod.ReCaptchaEnterpriseProvider, getToken: mod.getToken,
    }));
  }
  return dataModulesPromise;
}

window.__FIREBASE_LOAD_AUTH = loadAuthModules;
window.__FIREBASE_LOAD_DATA = loadDataModules;

window.__FIREBASE_CONFIG = FIREBASE_CONFIG;
window.__APP_CHECK_SITE_KEY = import.meta.env.VITE_FIREBASE_APP_CHECK_SITE_KEY || '';
window.__FIREBASE_PROJECT_ID = FIREBASE_CONFIG.projectId;
window.__normalizeCloudCustomer = value => { const clean=sanitizeCustomerForCloudValidation(value); const parsed=customerSchema.safeParse(clean); return parsed.success ? parsed.data : null; };
window.__normalizeCloudService = value => { const clean=sanitizeServiceForCloudValidation(value); const parsed=serviceSchema.safeParse(clean); return parsed.success ? parsed.data : null; };
window.__validateCloudCustomer = value => !!window.__normalizeCloudCustomer(value);
window.__validateCloudService = value => !!window.__normalizeCloudService(value);
