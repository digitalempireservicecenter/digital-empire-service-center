/*
 * Digital Empire UI compatibility bridge.
 * This is intentionally a classic (non-module) script and MUST load before
 * app.js. It keeps legacy inline onclick handlers working even if the ES
 * module is still loading, being HMR-reloaded, or a non-auth UI module fails.
 * Firebase Authentication is not implemented or modified here.
 */
(function(){
  'use strict';
  const names = [
    'viewCustomer','deleteCustomer','openReceipt','deleteService','duplicateService',
    'handleLogin','sendLoginReset','setLang','openCommandPalette','toggleTheme','showPage',
    'logout','openCustomerModal','renderCustomers','renderServices','openServiceModal',
    'renderReports','exportReportCSV','changePassword','forceUppercase','saveBizDetails',
    'downloadBackup','restoreBackup','closeModal','restrictDigits','handlePhotoUpload',
    'handleDocUpload','saveCustomer','saveService','onServiceCustomerChange','addServiceItemRow',
    'removeServiceItemRow','updateServiceItemField','updateServiceItemAmount','updateInvoiceSummary','updatePaymentDuePreview','printReceiptA4','markDuplicate',
    'renderCmdkResults','cmdkKeydown','cmdkGo','escAttr','quickInvoiceForCustomer','quickServiceTemplate','addQuickServiceTemplate','copyCustomerMobile',
    'saveBizDetails','downloadBackup','exportReportCSV','changePassword'
  ];
  const api = window.__DE_APP_API = window.__DE_APP_API || {};
  const queue = window.__DE_APP_QUEUE = window.__DE_APP_QUEUE || [];
  const state = window.__DE_APP_STATE = window.__DE_APP_STATE || {customers:[],services:[]};

  function proxy(name){
    return function(){
      const args = Array.prototype.slice.call(arguments);
      const fn = window.__DE_APP_API && window.__DE_APP_API[name];
      if(typeof fn === 'function') return fn.apply(window,args);
      queue.push({name,args});
      return undefined;
    };
  }
  names.forEach(name=>{
    if(typeof window[name] !== 'function') window[name]=proxy(name);
  });

  function defineArray(name,key){
    const desc=Object.getOwnPropertyDescriptor(window,name);
    if(!desc){
      Object.defineProperty(window,name,{
        configurable:true,
        enumerable:false,
        get:function(){ return (window.__DE_APP_STATE && Array.isArray(window.__DE_APP_STATE[key])) ? window.__DE_APP_STATE[key] : []; },
        set:function(v){ state[key]=Array.isArray(v)?v:[]; }
      });
    }
  }
  defineArray('CUSTOMERS','customers');
  defineArray('SERVICES','services');

  // Expose a small stable API for non-inline callers too.
  window.__DE_UI_BRIDGE_READY = true;
  window.__DE_UI_BRIDGE_VERSION = '43.0.0';
})();
