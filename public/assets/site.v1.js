(function () {
  'use strict';

  var currentLang = 'en';
  var MR_DICT = {
    pill_emerg: 'तातडीची सेवा २४×७',
    pill_help: 'हेल्पलाईन',
    nav_services: 'सेवा',
    nav_doctors: 'डॉक्टर',
    nav_why: 'आम्हाला का निवडावे',
    nav_check: 'अपॉइंटमेंट तपासा',
    nav_contact: 'संपर्क',
    nav_book: 'अपॉइंटमेंट बुक करा',
    mob_book: 'अपॉइंटमेंट बुक करा →',
    mob_call: '२४×७ कॉल करा',
    hero_badge: 'मल्टिस्पेशालिटी व ट्रॉमा केअर',
    hero_desc: 'चाकूर व लातूर जिल्ह्यासाठी विश्वसनीय मल्टिस्पेशालिटी हॉस्पिटल — २४×७ नॉर्मल डिलिव्हरी, सिझेरियन, हाडांची शस्त्रक्रिया, दंतचिकित्सा व जनरल मेडिसीन सेवा.',
    hero_call: 'आता कॉल करा',
    stat_emerg: 'तातडीची सेवा',
    stat_ded: 'समर्पित उपचार',
    stat_docs: 'तज्ञ डॉक्टर',
    stat_trust: 'चाकूर व लातूर सेवा',
    tile_book_p: 'ऑनलाइन पेमेंटसह त्वरित ओपीडी बुकिंग',
    tile_doc_h: 'आमचे तज्ञ डॉक्टर',
    tile_doc_p: 'आमच्या ४ अनुभवी डॉक्टरांची माहिती पहा',
    tile_chk_p: 'घरबसल्या अपॉइंटमेंट व टोकन तपासा',
    tile_emg_h: '२४×७ तातडीची सेवा',
    tile_emg_p: 'तात्काळ ट्रॉमा व अपघात हेल्पलाईन',
    spec_tag: 'विभाग व सुविधा',
    spec_title: 'आमचे प्रमुख वैद्यकीय विभाग',
    spec_sub: 'तज्ञ डॉक्टरांचा सल्ला, सुरक्षित प्रसूतीगृह, २४×७ ट्रॉमा उपचार आणि घरबसल्या ऑनलाइन व्हिडिओ सल्ला.',
    c1_h: 'अस्थिरोग व ट्रॉमा केअर',
    c1_p: 'फ्रॅक्चर उपचार, सांधेदुखी, हाडांची शस्त्रक्रिया आणि २४×७ अपघात तातडीची सेवा.',
    c2_h: 'प्रसूती व स्त्रीरोग विभाग',
    c2_p: 'संपूर्ण प्रसूती काळजी, २४×७ नॉर्मल डिलिव्हरी, सिझेरियन व स्त्रीरोग उपचार.',
    c3_h: 'दंतचिकित्सा व शस्त्रक्रिया',
    c3_p: 'वेदनारहित दातांचे उपचार, रूट कॅनाल, स्केलिंग आणि मौखिक आरोग्य सेवा.',
    c4_h: 'जनरल मेडिसीन',
    c4_p: 'ताप, संसर्ग, मधुमेह, रक्तदाब व दैनंदिन आजारांवर तज्ञ फिजिशियन उपचार.',
    c5_h: '२४×७ अपघात व तातडीची सेवा',
    c5_p: 'दिवसरात्र त्वरित अपघात उपचार व स्थिरीकरण सेवा (०२३८१-२९९१३३).',
    why_title: 'श्री आर.एम. पाटील हॉस्पिटल का निवडावे?',
    why_sub: 'अनुभवी तज्ञ डॉक्टर, २४×७ ट्रॉमा सज्जता, घरबसल्या व्हिडिओ सल्ला आणि लॉगिनशिवाय सोपी ऑनलाइन अपॉइंटमेंट बुकिंग.',
    why_s1: 'तातडीची व ट्रॉमा सेवा',
    why_s4_v: 'लॉगिन नाही',
    why_s4_k: 'त्वरित पुष्टीकरण',
    why_box_h: 'रुग्ण-प्रथम हॉस्पिटल मानके',
    why_l1: 'नोंदणीकृत तज्ञ उपचार: अस्थिरोग, स्त्रीरोग, दंत व जनरल फिजिशियन डॉक्टरांचा थेट सल्ला.',
    why_l2: 'पारदर्शक ऑनलाइन बुकिंग: उपलब्ध वेळ निवडा, सुरक्षित ऑनलाइन पेमेंट करा आणि त्वरित एसएमएस मिळवा.',
    why_l3: 'गोपनीयता-सुरक्षित तपासणी: अपॉइंटमेंट क्रमांक व मोबाईल क्रमांकाद्वारे घरबसल्या स्थिती पहा.',
    doc_tag: 'अनुभवी वैद्यकीय टीम',
    doc_title: 'आमचे तज्ञ डॉक्टर',
    doc_sub: 'ओपीडी अपॉइंटमेंट बुक करण्यासाठी खालीलपैकी डॉक्टर निवडा.',
    doc_all_depts: 'सर्व विभाग',
    tab_check: 'अपॉइंटमेंट / व्हिडिओ सल्ला तपासा',
    book_h2: 'ओपीडी अपॉइंटमेंट बुक करा',
    book_sub: 'खाते किंवा पासवर्डशिवाय त्वरित नोंदणी.',
    online_pill: 'फक्त ऑनलाइन पेमेंट (UPI / कार्ड / नेटबँकिंग)',
    lbl_dept: 'विभाग व डॉक्टर निवडा *',
    lbl_date: 'अपॉइंटमेंट तारीख *',
    lbl_slot: 'उपलब्ध वेळ *',
    lbl_first: 'पहिले नाव *',
    lbl_last: 'आडनाव *',
    lbl_mobile: '१०-अंकी मोबाईल क्रमांक *',
    pay_tag: 'अनिवार्य ऑनलाइन पेमेंट',
    pay_title: 'ऑनलाइन पेमेंट → त्वरित एसएमएस पुष्टीकरण',
    pay_sub: 'UPI / कार्ड / नेटबँकिंग • पेमेंटनंतर त्वरित पुष्टी',
    lbl_fee: 'फी',
    lbl_reason: 'भेटीचे कारण (ऐच्छिक)',
    lbl_ctype: 'तपासणीचा प्रकार *',
    opt_in_person: 'हॉस्पिटल भेट (ओपीडी — चाकूर)',
    opt_video_call: 'घरबसल्या व्हिडिओ कॉल (ऑनलाइन सल्ला)',
    vid_box_title: 'ऑनलाइन व्हिडिओ सल्ला',
    vid_join_btn: 'डॉक्टरांच्या व्हिडिओ कॉलमध्ये सहभागी व्हा →',
    lbl_consent: 'अपॉइंटमेंट निश्चित करण्यासाठी व पुष्टीकरण एसएमएस पाठवण्यासाठी श्री आर.एम. पाटील हॉस्पिटलकडे माझे नाव व मोबाईल क्रमांक साठवण्यास माझी संमती आहे.',
    lbl_wa: 'WhatsApp वरही अपॉइंटमेंट व ओपीडी क्रमांक अपडेट मिळवा (ऐच्छिक)',
    btn_book_sub: 'ऑनलाइन पेमेंटसह अपॉइंटमेंट निश्चित करा →',
    chk_h2: 'रुग्ण लॉगिन — स्थिती तपासा व व्हिडिओ कॉलमध्ये सहभागी व्हा',
    chk_sub: 'पासवर्ड लक्षात ठेवण्याची गरज नाही! तुमचा अपॉइंटमेंट क्रमांक (Login ID) आणि नोंदणीकृत १०-अंकी मोबाईल क्रमांक वापरून लॉगिन करा.',
    lbl_apptno: 'अपॉइंटमेंट क्रमांक (Login ID) *',
    lbl_regmob: '१०-अंकी मोबाईल क्रमांक (Password) *',
    btn_chk_sub: 'लॉगिन / स्थिती तपासा',
    faq_tag: 'रुग्ण माहिती',
    faq_title: 'नेहमी विचारले जाणारे प्रश्न (FAQ)',
    faq_sub: 'बुकिंग, तातडीची सेवा, ऑनलाइन पेमेंट आणि हॉस्पिटल सुविधांबद्दल थोडक्यात उत्तरे.',
    faq1_q: 'अपॉइंटमेंट बुक करण्यासाठी खाते किंवा पासवर्ड तयार करावा लागतो का?',
    faq1_a: 'नाही. तुम्ही या पेजवरून एका मिनिटात थेट ओपीडी अपॉइंटमेंट बुक करू शकता. बुकिंग झाल्यावर तुम्हाला अपॉइंटमेंट क्रमांक (APT-YYYYMMDD-NNN) आणि एसएमएस मिळतो.',
    faq2_q: 'घरबसल्या माझी अपॉइंटमेंट स्थिती कशी तपासायची?',
    faq2_a: 'वरील "अपॉइंटमेंट / व्हिडिओ सल्ला तपासा" टॅबवर जाऊन तुमचा अपॉइंटमेंट क्रमांक आणि नोंदणीकृत १०-अंकी मोबाईल क्रमांक भरा. गोपनीयतेसाठी क्लिनिकल नोंदी सार्वजनिकरित्या दाखवल्या जात नाहीत.',
    faq3_q: 'वैद्यकीय आणीबाणी किंवा अपघातात काय करावे?',
    faq3_a: 'तातडीच्या परिस्थितीत ऑनलाइन फॉर्म भरत बसू नका.',
    faq3_b: 'लगेच आमच्या २४×७ इमर्जन्सी हेल्पलाईनवर कॉल करा:',
    faq4_q: 'ऑनलाइन फी व अपॉइंटमेंट रद्द करण्याचे नियम काय आहेत?',
    faq4_a: 'वेळेच्या किमान २ तास आधी अपॉइंटमेंट रद्द केल्यास किंवा डॉक्टर इमर्जन्सी शस्त्रक्रियेत असल्यास विनामूल्य वेळ बदलून मिळेल किंवा ५-७ कामकाजाच्या दिवसांत संपूर्ण परतावा (Refund) मिळेल.',
    loc_tag: 'पत्ता व सुविधा',
    loc_title: 'श्री आर.एम. पाटील मल्टिस्पेशालिटी हॉस्पिटल, चाकूर',
    loc_addr: 'मनु-माधव प्लाझा, एसबीआय बँक इमारत, जुन्या बस स्टँडजवळ, चाकूर, जि. लातूर, महाराष्ट्र',
    ft_addr: 'मल्टिस्पेशालिटी हॉस्पिटल व ट्रॉमा केअर, मनु-माधव प्लाझा, एसबीआय बँक इमारत, जुन्या बस स्टँडजवळ, चाकूर, जि. लातूर, महाराष्ट्र.',
    loc_emg: '२४×७ इमर्जन्सी व रिसेप्शन',
    loc_maps: 'Google Maps वर दिशा पहा (चाकूर, लातूर)',
    ft_services: 'आमच्या सेवा',
    ft_support: 'रुग्ण सहाय्य',
    ft_privacy: 'गोपनीयता सूचना',
    ft_refund: 'परतावा व रद्दीकरण धोरण',
    ft_terms: 'नियम व अटी',
    ft_top: 'वर जा ↑'
  };
  var MR_PH = {
    doc_search_ph: 'डॉक्टरांचे नाव, पदवी किंवा विभागाने शोधा...',
    reason_ph: 'डॉक्टरांसाठी थोडक्यात नोंद (ऐच्छिक)'
  };
  function applyLanguage(lang) {
    currentLang = lang === 'mr' ? 'mr' : 'en';
    document.documentElement.lang = currentLang === 'mr' ? 'mr' : 'en';
    try { localStorage.setItem('rmp_lang', currentLang); } catch (e) {}
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      var k = el.getAttribute('data-i18n');
      if (!el.hasAttribute('data-orig-i18n')) el.setAttribute('data-orig-i18n', el.textContent);
      if (currentLang === 'mr' && MR_DICT[k]) el.textContent = MR_DICT[k];
      else if (currentLang === 'en') el.textContent = el.getAttribute('data-orig-i18n');
    });
    document.querySelectorAll('[data-i18n-ph]').forEach(function (el) {
      var k = el.getAttribute('data-i18n-ph');
      if (!el.hasAttribute('data-orig-ph')) el.setAttribute('data-orig-ph', el.getAttribute('placeholder') || '');
      if (currentLang === 'mr' && MR_PH[k]) el.setAttribute('placeholder', MR_PH[k]);
      else if (currentLang === 'en') el.setAttribute('placeholder', el.getAttribute('data-orig-ph'));
    });
    var tBtn = document.getElementById('lang-toggle-btn');
    if (tBtn) {
      tBtn.textContent = currentLang === 'mr' ? 'English' : '\u092e\u0930\u093e\u0920\u0940';
      tBtn.setAttribute('aria-pressed', currentLang === 'mr' ? 'true' : 'false');
    }
    if (typeof filterDoctors === 'function') filterDoctors();
  }

  var VERIFIED_DOCTORS = [
    { username: 'dr_rohan', full_name: 'Dr. Rohan Patil', specialization: 'Consultant Orthopaedician', qualification: 'MBBS, MD, D.Ortho, DNB (Ortho)', reg_no: '2008/10/3539', consultation_fee_inr: 500, department: 'Orthopaedics — Dr. Rohan Patil' },
    { username: 'dr_rahul', full_name: 'Dr. Rahul Patil', specialization: 'Consultant Obgy Specialist', qualification: 'MBBS, DGO, DNB (Obs & Gyn)', reg_no: '2022/12/9582', consultation_fee_inr: 500, department: 'Obstetrics & Gynaecology — Dr. Rahul Patil' },
    { username: 'dr_manjusha', full_name: 'Dr. Manjusha Patil', specialization: 'Dental Surgeon', qualification: 'BDS', reg_no: 'A-29811', consultation_fee_inr: 400, department: 'Dental Surgery — Dr. Manjusha Patil' },
    { username: 'dr_snehal', full_name: 'Dr. Snehal Patil', specialization: 'General Physician', qualification: 'MBBS', reg_no: 'A-2018/03/0645', consultation_fee_inr: 300, department: 'General Medicine — Dr. Snehal Patil' }
  ];

  var DEPT_TO_USER = {
    'Orthopaedics — Dr. Rohan Patil': 'dr_rohan',
    'Obstetrics & Gynaecology — Dr. Rahul Patil': 'dr_rahul',
    'Dental Surgery — Dr. Manjusha Patil': 'dr_manjusha',
    'General Medicine — Dr. Snehal Patil': 'dr_snehal'
  };

  var DEPT_TO_FEE = {
    'Orthopaedics — Dr. Rohan Patil': 500,
    'Obstetrics & Gynaecology — Dr. Rahul Patil': 500,
    'Dental Surgery — Dr. Manjusha Patil': 400,
    'General Medicine — Dr. Snehal Patil': 300
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function normalizeMobile(raw) {
    return String(raw || '')
      .replace(/[\s\-()+]/g, '')
      .replace(/^91(?=[6-9]\d{9}$)/, '')
      .replace(/^0(?=[6-9]\d{9}$)/, '')
      .trim();
  }

  var serverTodayIst = '';
  var slotsClosedReason = '';
  var slotsOpenCount = 0;

  function todayISO() {
    if (serverTodayIst) return serverTodayIst;
    return new Date(Date.now() + 330 * 60000).toISOString().slice(0, 10);
  }

  var tabBookBtn = document.getElementById('tab-book-btn');
  var tabCheckBtn = document.getElementById('tab-check-btn');
  var panelBook = document.getElementById('panel-book');
  var panelCheck = document.getElementById('panel-check');
  var dateInput = document.getElementById('book-date');
  var deptSelect = document.getElementById('book-department');
  var slotsGrid = document.getElementById('slots-grid');
  var slotsStatus = document.getElementById('slots-status-label');
  var slotHidden = document.getElementById('book-slot');

  function switchTab(tabName, shouldScroll) {
    var isCheck = tabName === 'check';
    panelBook.classList.toggle('hidden', isCheck);
    panelCheck.classList.toggle('hidden', !isCheck);
    tabBookBtn.classList.toggle('active', !isCheck);
    tabCheckBtn.classList.toggle('active', isCheck);
    if (shouldScroll) {
      document.getElementById('appointment-hub').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  tabBookBtn.addEventListener('click', function () { switchTab('book', false); });
  tabCheckBtn.addEventListener('click', function () { switchTab('check', false); });
  ['nav-book-btn', 'hero-book-btn', 'tile-book-btn', 'cta-book-pill', 'mob-sticky-book'].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener('click', function () { switchTab('book', true); });
  });
  ['nav-check-btn', 'tile-check-btn', 'cta-check-pill'].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener('click', function () { switchTab('check', true); });
  });

  var mobMenu = document.getElementById('mobile-menu');
  document.getElementById('mobile-menu-btn').addEventListener('click', function () {
    mobMenu.classList.toggle('hidden');
  });
  mobMenu.querySelectorAll('a').forEach(function (a) {
    a.addEventListener('click', function () { mobMenu.classList.add('hidden'); });
  });
  document.getElementById('mob-book-btn').addEventListener('click', function () {
    mobMenu.classList.add('hidden');
    switchTab('book', true);
  });
  document.getElementById('mob-check-btn').addEventListener('click', function () {
    mobMenu.classList.add('hidden');
    switchTab('check', true);
  });

  var privacyModal = document.getElementById('privacy-modal');

  var refundModal = document.getElementById('refund-modal');
  var termsModal = document.getElementById('terms-modal');
  if (privacyModal) {
    document.getElementById('open-privacy-btn').addEventListener('click', function () { privacyModal.classList.remove('hidden'); });
    document.getElementById('close-privacy-modal').addEventListener('click', function () { privacyModal.classList.add('hidden'); });
    document.getElementById('ok-privacy-modal').addEventListener('click', function () { privacyModal.classList.add('hidden'); });
  }
  if (refundModal) {
    document.getElementById('open-refund-btn').addEventListener('click', function () { refundModal.classList.remove('hidden'); });
    document.getElementById('close-refund-modal').addEventListener('click', function () { refundModal.classList.add('hidden'); });
    document.getElementById('ok-refund-modal').addEventListener('click', function () { refundModal.classList.add('hidden'); });
  }
  if (termsModal) {
    document.getElementById('open-terms-btn').addEventListener('click', function () { termsModal.classList.remove('hidden'); });
    document.getElementById('close-terms-modal').addEventListener('click', function () { termsModal.classList.add('hidden'); });
    document.getElementById('ok-terms-modal').addEventListener('click', function () { termsModal.classList.add('hidden'); });
  }

  function launchRazorpayCheckoutIfLive(pay, appt, patientName, mobile) {
    var orderId = pay && (pay.provider_order_id || pay.razorpay_order_id);
    if (!orderId || String(orderId).indexOf('order_local_') === 0) return;
    fetch('/api/payments/config')
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (cfg) {
        var keyId = (cfg && cfg.key_id) || (pay && pay.razorpay_key_id) || '';
        if (!keyId || String(keyId).indexOf('replace_with_') === 0) return;
        function openCheckout() {
          if (!window.Razorpay) return;
          var rzp = new window.Razorpay({
            key: keyId,
            amount: Number((pay && pay.amount_inr) || 500) * 100,
            currency: 'INR',
            name: 'Shri R.M. Patil Multi Speciality Hospital',
            description: 'OPD Consultation (' + (appt.appointment_number || '') + ')',
            order_id: orderId,
            prefill: { name: patientName, contact: mobile },
            theme: { color: '#00768A' },
            handler: function (resp) {
              fetch('/api/payments/online/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  appointment_id: appt.id,
                  order_id: resp.razorpay_order_id,
                  payment_id: resp.razorpay_payment_id,
                  signature: resp.razorpay_signature
                })
              }).then(function (r) {
                if (r.ok) {
                  var ctypeEl = document.getElementById('conf-ctype');
        if (ctypeEl) ctypeEl.textContent = (appt.consultation_type === 'video_call') ? 'Video Call from Home (Teleconsultation)' : 'Hospital Visit (In-Person OPD)';
        document.getElementById('conf-payment').textContent = '\u20B9' + ((pay && pay.amount_inr) || 500) + ' \u2014 Online UPI / Card (PAID)';
                }
              });
            }
          });
          rzp.open();
        }
        if (window.Razorpay) { openCheckout(); return; }
        var sc = document.createElement('script');
        sc.src = 'https://checkout.razorpay.com/v1/checkout.js';
        sc.async = true;
        sc.onload = openCheckout;
        document.body.appendChild(sc);
      })
      .catch(function () {});
  }

  function updateFeeBadge() {
    document.getElementById('live-fee-badge').textContent = '\u20B9' + (DEPT_TO_FEE[deptSelect.value] || 500);
  }


  var loadedDoctors = VERIFIED_DOCTORS.slice();
  function filterDoctors() {
    var q = (document.getElementById('doctor-search') ? document.getElementById('doctor-search').value : '').trim().toLowerCase();
    var dept = (document.getElementById('doctor-dept-filter') ? document.getElementById('doctor-dept-filter').value : '').trim().toLowerCase();
    var filtered = loadedDoctors.filter(function (doc) {
      var mappedDept = Object.keys(DEPT_TO_USER).find(function (k) { return DEPT_TO_USER[k] === doc.username; }) || '';
      var hay = ((doc.full_name || '') + ' ' + (doc.specialization || doc.specialty || '') + ' ' + (doc.qualification || '') + ' ' + (doc.department || '') + ' ' + (doc.department_name || '') + ' ' + (doc.department_code || '') + ' ' + mappedDept).toLowerCase();
      if (dept && hay.indexOf(dept) === -1) return false;
      if (q && hay.indexOf(q) === -1) return false;
      return true;
    });
    renderDoctors(filtered);
  }
  var docSearchEl = document.getElementById('doctor-search');
  var docDeptEl = document.getElementById('doctor-dept-filter');
  var docDebounce = null;
  if (docSearchEl) {
    docSearchEl.addEventListener('input', function () {
      clearTimeout(docDebounce);
      docDebounce = setTimeout(filterDoctors, 120);
    });
  }
  if (docDeptEl) docDeptEl.addEventListener('change', filterDoctors);

  function renderDoctors(doctorsList) {
    var grid = document.getElementById('doctors-grid');
    var isMr = currentLang === 'mr';
    if (!doctorsList.length) { grid.innerHTML = '<div style="grid-column:1/-1;text-align:center;padding:24px;color:#64748b;font-size:14px">' + (isMr ? '\u092f\u094b\u0917\u094d\u092f \u0921\u0949\u0915\u094d\u091f\u0930 \u0938\u093e\u092a\u0921\u0932\u0947 \u0928\u093e\u0939\u0940\u0924. \u0915\u0943\u092a\u092f\u093e \u0936\u094b\u0927 \u092c\u0926\u0932\u093e.' : 'No matching doctors found. Try clearing your search filter.') + '</div>'; return; }
    grid.innerHTML = doctorsList.map(function (doc) {
      var deptVal = doc.department || Object.keys(DEPT_TO_USER).find(function (k) { return DEPT_TO_USER[k] === doc.username; }) || '';
      var initials = (doc.full_name || 'DR').replace(/^Dr\.\s*/i, '').split(/\s+/).map(function (w) { return w[0]; }).join('').slice(0, 2).toUpperCase();
      var regLabel = isMr ? '\u0928\u094b\u0902\u0926\u0923\u0940: ' : 'Reg: ';
      var bookLabel = isMr ? (esc(doc.full_name) + ' \u0938\u094b\u092c\u0924 \u092c\u0941\u0915 \u0915\u0930\u093e') : ('Book with ' + esc(doc.full_name));
      return '<div class="doc-card"><div><div class="doc-top"><div class="doc-ava">' + esc(initials) + '</div><div><h3 class="doc-name">' + esc(doc.full_name) + '</h3><div class="doc-spec">' + esc(doc.specialization || doc.specialty || '') + '</div></div></div><p class="doc-qual">' + esc(doc.qualification) + '</p><div class="doc-meta"><span>' + regLabel + esc(doc.reg_no || doc.registration_no || '') + '</span><span class="doc-fee">&#8377;' + esc(doc.consultation_fee_inr || doc.consultation_fee || 0) + '</span></div></div><button type="button" data-book-dept="' + esc(deptVal) + '" class="doc-btn">' + bookLabel + '</button></div>';
    }).join('');

    grid.querySelectorAll('.doc-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var dept = btn.getAttribute('data-book-dept');
        if (dept) {
          deptSelect.value = dept;
          updateFeeBadge();
          document.getElementById('booking-confirm-card').classList.add('hidden');
          document.getElementById('booking-form-wrap').classList.remove('hidden');
          switchTab('book', true);
          loadSlots();
        }
      });
    });
  }

  function loadSlots() {
    var docUser = DEPT_TO_USER[deptSelect.value] || 'dr_rohan';
    var dt = dateInput.value || todayISO();
    slotHidden.value = '';
    slotsClosedReason = '';
    slotsOpenCount = 0;
    slotsStatus.textContent = currentLang === 'mr' ? 'उपलब्ध वेळा तपासत आहे...' : 'Checking live availability...';
    slotsGrid.innerHTML = '<div class="skel-slot"></div>'.repeat(6);

    fetch('/api/doctors/' + encodeURIComponent(docUser) + '/slots?date=' + encodeURIComponent(dt))
      .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, data: d }; }); })
      .then(function (out) {
        if (!out.ok) {
          slotsClosedReason = out.data.error || 'Could not load slots for this date.';
          slotsStatus.textContent = slotsClosedReason;
          slotsGrid.innerHTML = '';
          return;
        }
        if (out.data.closed_reason) {
          slotsClosedReason = out.data.closed_reason;
          slotsStatus.textContent = out.data.closed_reason;
          slotsGrid.innerHTML = '<div style="grid-column:1/-1;font-size:12.5px;color:#92400e;background:#fffbeb;border:1px solid #fde68a;border-radius:10px;padding:10px 12px">' + esc(out.data.closed_reason) + '</div>';
          return;
        }
        var openSlots = out.data.available_slots || [];
        var bookedSet = new Set(out.data.booked_slots || []);
        slotsOpenCount = openSlots.length;
        var allSlots = Array.from(new Set(openSlots.concat(Array.from(bookedSet)))).sort();
        if (!allSlots.length) {
          slotsStatus.textContent = 'No open slots on this date.';
          slotsGrid.innerHTML = '<div style="grid-column:1/-1;font-size:12.5px;color:#64748b">No slots available for this date. Please choose another date.</div>';
          return;
        }
        slotsStatus.textContent = openSlots.length + ' open slot(s)';
        slotsGrid.innerHTML = allSlots.map(function (slot) {
          if (bookedSet.has(slot)) {
            return '<button type="button" disabled class="slot-btn">' + esc(slot) + '</button>';
          }
          return '<button type="button" data-slot="' + esc(slot) + '" class="slot-btn">' + esc(slot) + '</button>';
        }).join('');

        slotsGrid.querySelectorAll('button[data-slot]').forEach(function (b) {
          b.addEventListener('click', function () {
            slotsGrid.querySelectorAll('button[data-slot]').forEach(function (x) { x.classList.remove('active'); });
            b.classList.add('active');
            slotHidden.value = b.getAttribute('data-slot');
          });
        });
        var firstOpen = slotsGrid.querySelector('button[data-slot]');
        if (firstOpen) firstOpen.click();
      })
      .catch(function () {
        slotsStatus.textContent = 'Connection issue loading slots.';
        slotsGrid.innerHTML = '<div style="grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;gap:8px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;border-radius:10px;padding:10px 12px;font-size:12.5px"><span>Could not load slots. Check connection or call 02381-299133.</span><button type="button" id="retry-slots-btn" class="btn-pill-teal" style="padding:6px 12px;min-height:32px;font-size:12px">Retry</button></div>';
        var rb = document.getElementById('retry-slots-btn');
        if (rb) rb.addEventListener('click', loadSlots);
      });
  }

  deptSelect.addEventListener('change', function () { updateFeeBadge(); loadSlots(); });
  dateInput.addEventListener('change', loadSlots);

  var lastConfirmedApptNo = '';
  var lastConfirmedMobile = '';
  var currentIdempotencyKey = '';

  document.getElementById('booking-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var errBox = document.getElementById('book-error');
    errBox.classList.add('hidden');

    var firstName = document.getElementById('book-first').value.trim();
    var lastName = document.getElementById('book-last').value.trim();
    var mobile = normalizeMobile(document.getElementById('book-mobile').value);
    var department = deptSelect.value;
    var appointmentDate = dateInput.value;
    var slotTime = slotHidden.value;
    var message = document.getElementById('book-message').value.trim();
    var consent = document.getElementById('book-consent').checked;
    var whatsappOptIn = document.getElementById('book-whatsapp') ? document.getElementById('book-whatsapp').checked : false;

    if (!consent) {
      errBox.textContent = 'Please tick the consent box to confirm your appointment.';
      errBox.classList.remove('hidden');
      return;
    }
    if (slotsClosedReason) {
      errBox.textContent = slotsClosedReason;
      errBox.classList.remove('hidden');
      return;
    }
    if (slotsOpenCount > 0 && !slotTime) {
      errBox.textContent = 'Please select an available time slot.';
      errBox.classList.remove('hidden');
      return;
    }
    if (!firstName || !lastName) {
      errBox.textContent = 'Please enter both first name and last name.';
      errBox.classList.remove('hidden');
      return;
    }
    if (!/^[6-9]\d{9}$/.test(mobile)) {
      errBox.textContent = 'Please enter a valid 10-digit Indian mobile number.';
      errBox.classList.remove('hidden');
      return;
    }

    var btn = document.getElementById('book-submit-btn');
    btn.disabled = true;
    btn.textContent = currentLang === 'mr' ? '\u0928\u093f\u0936\u094d\u091a\u093f\u0924 \u0915\u0930\u0924 \u0906\u0939\u0947...' : 'Confirming...';

    if (!currentIdempotencyKey) {
      currentIdempotencyKey = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID()
        : ('idem-' + Date.now() + '-' + Math.random().toString(36).slice(2, 10));
    }

    fetch('/api/appointments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': currentIdempotencyKey },
      body: JSON.stringify({
        first_name: firstName,
        last_name: lastName,
        mobile: mobile,
        department: department,
        appointment_date: appointmentDate,
        slot_time: slotTime,
        payment_method: 'online_razorpay',
        consultation_type: (document.getElementById('book-ctype') ? document.getElementById('book-ctype').value : 'in_person'),
        whatsapp_opt_in: whatsappOptIn,
        message: message,
        website_url: (document.getElementById('book-website') ? document.getElementById('book-website').value : '')
      })
    })
      .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, status: res.status, data: d }; }); })
      .then(function (out) {
        if (!out.ok) {
          errBox.textContent = out.data.error || 'Could not confirm appointment. Please try another slot.';
          errBox.classList.remove('hidden');
          if (out.status === 409) loadSlots();
          return;
        }
        var appt = out.data.appointment || {};
        var pay = out.data.payment || {};
        var sms = out.data.confirmation_sms || {};
        var wa = out.data.confirmation_whatsapp || null;

        lastConfirmedApptNo = appt.appointment_number || '';
        lastConfirmedMobile = mobile;

        document.getElementById('conf-appt-no').textContent = lastConfirmedApptNo;
        document.getElementById('conf-appt-no-inline').textContent = lastConfirmedApptNo;
        document.getElementById('conf-status').textContent = (appt.status || 'confirmed').toUpperCase();
        document.getElementById('conf-patient').textContent = firstName + ' ' + lastName;
        document.getElementById('conf-department').textContent = appt.department || department;
        document.getElementById('conf-datetime').textContent = (appt.appointment_date || appointmentDate) + (appt.slot_time ? ' at ' + appt.slot_time : '');
        var confCtype = document.getElementById('conf-ctype');
        if (confCtype) confCtype.textContent = (appt.consultation_type === 'video_call') ? 'Video Call from Home (Teleconsultation)' : 'Hospital Visit (In-Person OPD)';
        document.getElementById('conf-payment').textContent = '\u20B9' + (pay.amount_inr || DEPT_TO_FEE[department] || 500) + ' \u2014 Online UPI / Card (' + String(pay.payment_status || 'PENDING').toUpperCase() + ')';
        document.getElementById('conf-sms-text').textContent = (sms.text || 'Appointment confirmation processed.') + (wa ? ' [WhatsApp alert: ' + String(wa.status || 'queued_local').toUpperCase() + ']' : '');

        document.getElementById('booking-form-wrap').classList.add('hidden');
        document.getElementById('booking-confirm-card').classList.remove('hidden');
        launchRazorpayCheckoutIfLive(pay, appt, firstName + ' ' + lastName, mobile);
      })
      .catch(function () {
        errBox.textContent = 'Network error while booking. Please try again.';
        errBox.classList.remove('hidden');
      })
      .finally(function () {
        btn.disabled = false;
        btn.textContent = currentLang === 'mr' ? MR_DICT.btn_book_sub : 'Proceed with Online Payment & Confirm \u2192';
      });
  });

  document.getElementById('conf-print-btn').addEventListener('click', function () { window.print(); });
  document.getElementById('res-print-btn').addEventListener('click', function () { window.print(); });
  document.getElementById('conf-new-btn').addEventListener('click', function () {
    currentIdempotencyKey = '';
    document.getElementById('booking-form').reset();
    document.getElementById('book-error').classList.add('hidden');
    var td = todayISO();
    dateInput.min = td;
    dateInput.value = td;
    updateFeeBadge();
    document.getElementById('booking-confirm-card').classList.add('hidden');
    document.getElementById('booking-form-wrap').classList.remove('hidden');
    loadSlots();
  });
  document.getElementById('conf-verify-btn').addEventListener('click', function () {
    document.getElementById('check-appt-no').value = lastConfirmedApptNo;
    document.getElementById('check-mobile').value = lastConfirmedMobile;
    switchTab('check', false);
    document.getElementById('check-form').dispatchEvent(new Event('submit', { cancelable: true }));
  });

  document.getElementById('check-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var errBox = document.getElementById('check-error');
    var resCard = document.getElementById('check-result-card');
    errBox.classList.add('hidden');
    resCard.classList.add('hidden');

    var apptNo = document.getElementById('check-appt-no').value.trim().toUpperCase();
    var mobile = normalizeMobile(document.getElementById('check-mobile').value);
    if (!apptNo || !/^[6-9]\d{9}$/.test(mobile)) {
      errBox.textContent = 'Please enter both your Appointment Number (e.g. APT-20261128-001) and 10-digit registered mobile number.';
      errBox.classList.remove('hidden');
      return;
    }

    var btn = document.getElementById('check-submit-btn');
    btn.disabled = true;
    btn.textContent = currentLang === 'mr' ? 'तपासत आहे...' : 'Checking...';

    fetch('/api/appointments/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appointment_number: apptNo, mobile: mobile })
    })
      .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, data: d }; }); })
      .then(function (out) {
        if (!out.ok || !out.data.found) {
          errBox.textContent = out.data.error || 'No appointment found matching those details.';
          errBox.classList.remove('hidden');
          return;
        }
        var a = out.data.appointment;
        document.getElementById('res-appt-no').textContent = a.appointment_number;
        document.getElementById('res-patient').textContent = a.patient_name;
        document.getElementById('res-doctor').textContent = a.doctor_name;
        document.getElementById('res-qual').textContent = a.doctor_qualification || '';
        document.getElementById('res-datetime').textContent = a.appointment_date + (a.slot_time ? ' at ' + a.slot_time : '');
        document.getElementById('res-checkin').textContent = a.checked_in
          ? 'Checked In' + (a.queue_token ? ' (Token ' + a.queue_token + ')' : '')
          : 'Not Checked In Yet (Show Appointment No. at Reception)';
        var rctypeEl = document.getElementById('res-ctype');
        if (rctypeEl) rctypeEl.textContent = (a.consultation_type === 'video_call') ? 'Video Call from Home (Teleconsultation)' : 'Hospital Visit (In-Person OPD)';
        document.getElementById('res-fee').textContent = '\u20B9' + a.consultation_fee + ' \u2014 ' + String(a.payment_status || 'PENDING').toUpperCase();
        document.getElementById('res-status-badge').textContent = String(a.status || 'confirmed').toUpperCase();
        var vBox = document.getElementById('res-video-box');
        var vSt = document.getElementById('res-video-status');
        var vBtn = document.getElementById('res-video-join-btn');
        if (vBox && a.consultation_type === 'video_call') {
          vBox.classList.remove('hidden');
          if (a.video_join_url) {
            vSt.textContent = currentLang === 'mr' ? 'डॉक्टरांनी तुमची खाजगी व्हिडिओ कॉल रूम सुरू केली आहे!' : 'Doctor has opened your private video consultation room!';
            vBtn.href = a.video_join_url;
            vBtn.classList.remove('hidden');
          } else if (String(a.payment_status || '').toUpperCase() !== 'PAID') {
            vSt.textContent = currentLang === 'mr' ? 'व्हिडिओ सल्ला सुरू करण्यासाठी ऑनलाइन पेमेंट पूर्ण करा.' : 'Complete online payment to unlock your video consultation room.';
            vBtn.href = '#';
            vBtn.classList.add('hidden');
          } else {
            vSt.textContent = currentLang === 'mr' ? 'पेमेंट पूर्ण! डॉक्टरांनी व्हिडिओ कॉल सुरू करण्याची प्रतीक्षा करा.' : 'Payment Confirmed! Waiting for Doctor to start the video call at your booked slot time.';
            vBtn.href = '#';
            vBtn.classList.add('hidden');
          }
        } else if (vBox) {
          if (vBtn) { vBtn.href = '#'; vBtn.classList.add('hidden'); }
          vBox.classList.add('hidden');
        }
        resCard.classList.remove('hidden');
      })
      .catch(function () {
        errBox.textContent = 'Unable to verify right now. Please try again.';
        errBox.classList.remove('hidden');
      })
      .finally(function () {
        btn.disabled = false;
        btn.textContent = currentLang === 'mr' ? MR_DICT.btn_chk_sub : 'Sign In / Check Status';
      });
  });


  window.addEventListener('offline', function () {
    if (!document.getElementById('offline-banner')) {
      var b = document.createElement('div');
      b.id = 'offline-banner';
      b.className = 'offline-bar no-print';
      b.textContent = 'You appear to be offline. For urgent care, call 02381-299133 or 94217 62599.';
      document.body.insertBefore(b, document.body.firstChild);
    }
  });
  window.addEventListener('online', function () {
    var b = document.getElementById('offline-banner');
    if (b) b.remove();
    loadSlots();
  });

  // Initialize immediately
  var langBtn = document.getElementById('lang-toggle-btn');
  if (langBtn) {
    langBtn.addEventListener('click', function () {
      applyLanguage(currentLang === 'mr' ? 'en' : 'mr');
    });
  }
  try {
    var savedLang = localStorage.getItem('rmp_lang');
    if (savedLang === 'mr') applyLanguage('mr');
  } catch (e) {}

  var today = todayISO();
  dateInput.min = today;
  dateInput.value = today;
  updateFeeBadge();
  renderDoctors(VERIFIED_DOCTORS);

  fetch('/api/public/info')
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (info) {
      if (!info) return;
      if (info.today_ist) { serverTodayIst = info.today_ist; dateInput.min = info.today_ist; dateInput.value = info.today_ist; }
      if (Array.isArray(info.doctors) && info.doctors.length) {
        loadedDoctors = info.doctors;
        info.doctors.forEach(function (d) {
          var key = Object.keys(DEPT_TO_USER).find(function (k) { return DEPT_TO_USER[k] === d.username; });
          if (key && d.consultation_fee_inr) DEPT_TO_FEE[key] = Number(d.consultation_fee_inr);
        });
        updateFeeBadge();
        filterDoctors();
      }
    })
    .catch(function () {})
    .finally(loadSlots);
})();
