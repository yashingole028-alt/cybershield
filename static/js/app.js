(() => {
  'use strict';

  const I18N = window.CYBERSHIELD_I18N;
  const NS = 'http://www.w3.org/2000/svg';
  const VIEWS = ['scam', 'url', 'password', 'quiz', 'guide', 'dashboard'];
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  const store = {
    get(key) { try { return localStorage.getItem(key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch { /* storage can be blocked */ } },
  };

  // ---------- State ----------
  let lang = (['mr', 'hi'].includes(store.get('cs_lang'))) ? store.get('cs_lang') : 'en';
  let lastMessage = null;
  let lastUrl = null;
  let lastStats = null;
  let simIdx = 0;
  let simPicked = null;
  let questions = [];
  let answers = [];
  let currentQ = 0;
  let sessionPhase = 'general';
  let lastQuizResult = null;
  let generated = null;
  let qrReady = false;
  let qrNoteState = null;
  let networkInfo = null;

  // ---------- Helpers ----------
  function t(key, vars) {
    const dict = I18N[lang] || I18N.en;
    let text = dict[key] !== undefined ? dict[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
    if (typeof text === 'string' && vars) {
      text = text.replace(/\{(\w+)\}/g, (_, name) => (vars[name] !== undefined ? vars[name] : ''));
    }
    return text;
  }

  // Pick the localised server field: tries current lang first, falls back to English.
  function tl(en, mr, hi) {
    if (lang === 'mr' && mr) return mr;
    if (lang === 'hi' && hi) return hi;
    return en;
  }

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key === 'style') for (const [p, v] of Object.entries(value)) el.style.setProperty(p, v);
      else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : value);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function fill(el, ...kids) {
    el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
  }

  function icon(name) {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.append(use);
    return svg;
  }

  async function postJson(url, body) {
    let res;
    try {
      res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    } catch {
      throw new Error(t('err_network'));
    }
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) throw new Error((data && data.error) || t('err_generic'));
    return data;
  }

  const levelIcon = (level) => icon(level === 'low' ? 'check' : 'alert');

  // ---------- Language ----------
  function applyLanguage(next) {
    lang = (['mr', 'hi'].includes(next)) ? next : 'en';
    store.set('cs_lang', lang);
    document.documentElement.lang = lang;

    const dict = I18N[lang];
    $$('[data-i18n]').forEach((el) => {
      const value = dict[el.dataset.i18n];
      if (typeof value === 'string') el.textContent = value;
    });
    $$('[data-i18n-placeholder]').forEach((el) => {
      const value = dict[el.dataset.i18nPlaceholder];
      if (typeof value === 'string') el.setAttribute('placeholder', value);
    });
    $$('.lang-btn').forEach((btn) => btn.setAttribute('aria-pressed', String(btn.dataset.lang === lang)));

    renderLists();
    populateReportCategories();
    renderSimulator();
    syncPasswordToggle();
    updatePasswordAudit();
    updateChecklist();
    renderPledgeState();
    renderQrNote();
    if (lastMessage && !$('#message-result').classList.contains('hidden')) renderMessageResult(lastMessage);
    if (lastUrl && !$('#url-result').classList.contains('hidden')) renderUrlResult(lastUrl);
    if (questions.length) {
      if (lastQuizResult) renderQuizResult(lastQuizResult);
      else renderQuestion();
    }
    if (lastStats) renderDashboard(lastStats);
  }

  // ---------- Routing ----------
  function showView(id, { push = true, focusId = null } = {}) {
    const target = VIEWS.includes(id) ? id : 'scam';
    $$('.view').forEach((view) => view.classList.toggle('active', view.id === target));
    $$('.main-nav a').forEach((link) => {
      if (link.dataset.section === target) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    if (push && location.hash !== '#' + target) history.pushState(null, '', '#' + target);
    if (target === 'dashboard') { loadStats(); initQr(); }
    window.scrollTo(0, 0);
    const focusEl = focusId ? document.getElementById(focusId) : $('#main');
    if (focusEl) {
      focusEl.focus({ preventScroll: true });
      if (focusId) focusEl.scrollIntoView({ block: 'start' });
    }
  }

  $$('a[data-section]').forEach((link) => {
    link.addEventListener('click', (event) => {
      event.preventDefault();
      showView(link.dataset.section, { focusId: link.dataset.focus || null });
    });
  });
  const routeFromHash = () => showView(location.hash.replace(/^#/, ''), { push: false });
  window.addEventListener('popstate', routeFromHash);

  // ---------- Language buttons ----------
  $$('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => applyLanguage(btn.dataset.lang));
  });

  // ---------- 1. Static lists ----------
  function renderLists() {
    const flagsList = $('#guide-flags-list');
    if (flagsList) {
      fill(flagsList, ...t('flags_list').map((f) =>
        h('li', {}, h('strong', { text: f.lead }), ' ' + f.text)
      ));
    }
    const rulesList = $('#guide-rules-list');
    if (rulesList) {
      fill(rulesList, ...t('rules_list').map((r) => h('li', { text: r })));
    }
    const pwTips = $('#pw-tips-list');
    if (pwTips) {
      fill(pwTips, ...t('pw_tips').map((tip) => h('li', { text: tip })));
    }
  }

  // ---------- 2. Scam simulator ----------
  const SIMULATIONS = [
    {
      sender: 'VK-BNKALRT',
      sender_mr: 'VK-BNKALRT',
      sender_hi: 'VK-BNKALRT',
      time: 'Just now',
      time_mr: 'आत्ताच',
      time_hi: 'अभी',
      text: 'URGENT: Your bank account will be blocked today. Update KYC here: http://bank-kyc-update.xyz/login',
      text_mr: 'तात्काळ: तुमचे बँक खाते आज बंद होईल. येथे KYC अपडेट करा: http://bank-kyc-update.xyz/login',
      text_hi: 'URGENT: आपका bank account आज block होगा। KYC update करें: http://bank-kyc-update.xyz/login',
      choices: [
        { label: 'Click the link', label_mr: 'लिंकवर क्लिक करा', label_hi: 'Link पर click करें', safe: false, feedback: 'That link is a phishing site. Never click links in SMS messages.', feedback_mr: 'ती एक फिशिंग साइट आहे. SMS मधील लिंकवर कधीही क्लिक करू नका.', feedback_hi: 'वह एक phishing site है। SMS में links पर कभी click न करें।' },
        { label: 'Call back the number', label_mr: 'नंबरवर कॉलबॅक करा', label_hi: 'Number पर call back करें', safe: false, feedback: 'Short codes cannot receive calls. Use the official bank app or website.', feedback_mr: 'शॉर्ट कोडवर कॉल होत नाही. अधिकृत बँक अ‍ॅप किंवा वेबसाइट वापरा.', feedback_hi: 'Short codes पर call नहीं होती। Official bank app या website use करें।' },
        { label: 'Log in to the official app', label_mr: 'अधिकृत अ‍ॅपमध्ये लॉग इन करा', label_hi: 'Official app में login करें', safe: true, feedback: 'Correct. Always use the official app or type the known address yourself.', feedback_mr: 'बरोबर. नेहमी अधिकृत अ‍ॅप वापरा किंवा स्वतः खरा पत्ता टाइप करा.', feedback_hi: 'सही। हमेशा official app use करें या खुद address type करें।' },
      ],
    },
    {
      sender: 'Unknown',
      sender_mr: 'अनोळखी',
      sender_hi: 'Unknown',
      time: 'Just now',
      time_mr: 'आत्ताच',
      time_hi: 'अभी',
      text: 'Scan this QR code and enter your UPI PIN to RECEIVE ₹5,000 refund immediately.',
      text_mr: 'हा QR कोड स्कॅन करा आणि ₹5,000 रिफंड मिळवण्यासाठी UPI PIN टाका.',
      text_hi: 'यह QR code scan करें और ₹5,000 refund RECEIVE करने के लिए UPI PIN डालें।',
      choices: [
        { label: 'Scan and enter PIN', label_mr: 'स्कॅन करा आणि PIN टाका', label_hi: 'Scan करें और PIN डालें', safe: false, feedback: 'You never enter a UPI PIN to receive money. This is the QR refund trick.', feedback_mr: 'पैसे मिळवण्यासाठी कधीही UPI PIN लागत नाही. हीच QR रिफंड युक्ती आहे.', feedback_hi: 'पैसे receive करने के लिए UPI PIN कभी नहीं डालते। यह QR refund trick है।' },
        { label: 'Ignore the message', label_mr: 'मेसेज दुर्लक्षित करा', label_hi: 'Message ignore करें', safe: true, feedback: 'Correct. No legitimate refund requires you to scan a QR code or enter a PIN.', feedback_mr: 'बरोबर. कोणत्याही खऱ्या रिफंडसाठी QR स्कॅन किंवा PIN लागत नाही.', feedback_hi: 'सही। किसी भी असली refund के लिए QR scan या PIN की ज़रूरत नहीं होती।' },
        { label: 'Ask a friend to try first', label_mr: 'मित्राला आधी प्रयत्न करायला सांगा', label_hi: 'दोस्त को पहले try करने दें', safe: false, feedback: 'That just shifts the harm to someone else. The message is a scam.', feedback_mr: 'त्यामुळे नुकसान दुसऱ्याला होईल. हा मेसेज फसवणूक आहे.', feedback_hi: 'इससे नुकसान किसी और को होगा। यह message एक scam है।' },
      ],
    },
    {
      sender: 'Unknown WhatsApp',
      sender_mr: 'अनोळखी WhatsApp',
      sender_hi: 'Unknown WhatsApp',
      time: '11:42 PM',
      time_mr: 'रात्री 11:42',
      time_hi: 'रात 11:42',
      text: "Hi, I'm your friend. I'm stuck somewhere. No phone! Please send ₹5,000 urgently.",
      text_mr: 'नमस्कार, मी तुमचा मित्र आहे. कुठेतरी अडकलो आहे. फोन नाही! कृपया तातडीने ₹5,000 पाठवा.',
      text_hi: 'Hi, मैं तुम्हारा दोस्त हूं। कहीं फंस गया हूं। Phone नहीं! कृपया तुरंत ₹5,000 भेजो।',
      choices: [
        { label: 'Send ₹5,000', label_mr: '₹5,000 पाठवा', label_hi: '₹5,000 भेजें', safe: false, feedback: 'An unknown number cannot prove identity. Never send money without a voice call.', feedback_mr: 'अनोळखी नंबरवरून ओळख सिद्ध होत नाही. आवाज ऐकल्याशिवाय पैसे पाठवू नका.', feedback_hi: 'Unknown number से identity prove नहीं होती। Voice call के बिना पैसे न भेजें।' },
        { label: 'Call your friend on their real number', label_mr: 'मित्राच्या खऱ्या नंबरवर कॉल करा', label_hi: 'दोस्त के असली number पर call करें', safe: true, feedback: 'Correct. Always verify through a channel you already trust before sending money.', feedback_mr: 'बरोबर. पैसे पाठवण्यापूर्वी नेहमी तुम्हाला माहित असलेल्या माध्यमातून खात्री करा.', feedback_hi: 'सही। पैसे भेजने से पहले हमेशा किसी trusted channel से verify करें।' },
        { label: 'Ask for their UPI ID', label_mr: 'त्यांचा UPI ID विचारा', label_hi: 'उनका UPI ID पूछें', safe: false, feedback: 'The scammer will give you a fake UPI ID. Verify identity first.', feedback_mr: 'फसवणूक करणारा बनावट UPI ID देईल. आधी ओळख पटवा.', feedback_hi: 'Scammer fake UPI ID देगा। पहले identity verify करें।' },
      ],
    },
    {
      sender: 'Electricity Board',
      sender_mr: 'वीज मंडळ',
      sender_hi: 'Electricity Board',
      time: '9:15 PM',
      time_mr: 'रात्री 9:15',
      time_hi: 'रात 9:15',
      text: 'Electricity Board Alert: Your power will be disconnected tonight at 9:30 PM. Call support and install AnyDesk immediately.',
      text_mr: 'वीज मंडळ सूचना: तुमचा वीज पुरवठा आज रात्री ९:३० वाजता खंडित होईल. सपोर्टला कॉल करा आणि AnyDesk लगेच इन्स्टॉल करा.',
      text_hi: 'Electricity Board Alert: आपकी बिजली आज रात 9:30 बजे काट दी जाएगी। Support को call करें और AnyDesk तुरंत install करें।',
      choices: [
        { label: 'Install AnyDesk', label_mr: 'AnyDesk इन्स्टॉल करा', label_hi: 'AnyDesk install करें', safe: false, feedback: 'AnyDesk lets scammers see your screen and steal OTPs. Never install it on request.', feedback_mr: 'AnyDesk मुळे फसवणूक करणारे तुमची स्क्रीन पाहून OTP चोरू शकतात. कोणाच्या सांगण्यावरून ते इन्स्टॉल करू नका.', feedback_hi: 'AnyDesk से scammers आपकी screen देख सकते हैं और OTP चुरा सकते हैं। कभी install न करें।' },
        { label: 'Call the number in the message', label_mr: 'मेसेजमधील नंबरवर कॉल करा', label_hi: 'Message के number पर call करें', safe: false, feedback: 'That number belongs to the scammer. Use the number on your electricity bill instead.', feedback_mr: 'तो नंबर फसवणूक करणाऱ्याचा आहे. तुमच्या वीज बिलावरील नंबर वापरा.', feedback_hi: 'वह number scammer का है। अपने electricity bill का number use करें।' },
        { label: 'Check your electricity bill and call the official number', label_mr: 'वीज बिल तपासा आणि अधिकृत नंबरवर कॉल करा', label_hi: 'Electricity bill check करें और official number पर call करें', safe: true, feedback: 'Correct. Genuine boards never ask you to install remote-access apps.', feedback_mr: 'बरोबर. खऱ्या वीज मंडळ कधीही रिमोट अ‍ॅप इन्स्टॉल करायला सांगत नाही.', feedback_hi: 'सही। असली electricity board कभी remote-access apps install करने को नहीं कहते।' },
      ],
    },
  ];

  function renderSimulator(focusSelector) {
    const stage = $('#sim-stage');
    if (!stage) return;
    const sim = SIMULATIONS[simIdx % SIMULATIONS.length];
    const picked = simPicked === null ? null : sim.choices[simPicked];
    const choices = sim.choices.map((choice, index) => {
      const state = simPicked === index ? (choice.safe ? ' is-safe' : ' is-trap') : '';
      return h('button', {
        type: 'button',
        class: 'sim-choice' + state,
        'data-sim-choice': String(index),
        onclick: () => { simPicked = index; renderSimulator(`[data-sim-choice="${index}"]`); },
      },
      h('span', { text: tl(choice.label, choice.label_mr, choice.label_hi) }),
      simPicked === index ? icon(choice.safe ? 'check' : 'x') : null);
    });

    fill(stage,
      h('div', { class: 'phone' },
        h('div', { class: 'phone-head' },
          h('strong', { text: tl(sim.sender, sim.sender_mr, sim.sender_hi) }),
          h('span', { text: tl(sim.time, sim.time_mr, sim.time_hi) })),
        h('div', { class: 'phone-body' },
          h('div', { class: 'sms', text: tl(sim.text, sim.text_mr, sim.text_hi) }))),
      h('div', { class: 'sim-choices' }, choices),
      picked
        ? h('div', {
            class: 'sim-feedback ' + (picked.safe ? 'safe' : 'trap'),
            role: 'status',
            text: tl(picked.feedback, picked.feedback_mr, picked.feedback_hi),
          })
        : null,
      h('div', { class: 'sim-nav' },
        h('button', { type: 'button', class: 'text-btn', text: t('sim_analyze'), onclick: () => {
          $('#message-input').value = tl(sim.text, sim.text_mr, sim.text_hi);
          showView('scam');
          $('#analyse-message').click();
        } }),
        h('span', { class: 'count', text: t('sim_counter', { n: (simIdx % SIMULATIONS.length) + 1, total: SIMULATIONS.length }) }),
        h('span', { class: 'btn-row', style: { margin: '0' } },
          h('button', { type: 'button', class: 'chip', id: 'sim-prev', text: t('sim_prev'), onclick: () => {
            simIdx = (simIdx - 1 + SIMULATIONS.length) % SIMULATIONS.length;
            simPicked = null;
            renderSimulator('#sim-prev');
          } }),
          h('button', { type: 'button', class: 'chip', id: 'sim-next', text: t('sim_next'), onclick: () => {
            simIdx = (simIdx + 1) % SIMULATIONS.length;
            simPicked = null;
            renderSimulator('#sim-next');
          } }))));
    if (focusSelector) {
      const target = $(focusSelector, stage);
      if (target) target.focus();
    }
  }

  // ---------- 3. Message checker ----------
  $('#analyse-message').addEventListener('click', async () => {
    const input = $('#message-input');
    const text = input.value.trim();
    if (!text) { $('#message-error').textContent = t('err_empty_msg'); return; }
    $('#message-error').textContent = '';
    const btn = $('#analyse-message');
    btn.disabled = true;
    btn.textContent = t('checking');
    const result = $('#message-result');
    result.classList.add('hidden');
    try {
      lastMessage = await postJson('/api/check-message', { message: text });
      renderMessageResult(lastMessage);
      result.classList.remove('hidden');
      result.focus();
    } catch (err) {
      $('#message-error').textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.textContent = t('scan_btn');
    }
  });

  $('#clear-message').addEventListener('click', () => {
    $('#message-input').value = '';
    $('#message-error').textContent = '';
    lastMessage = null;
    const r = $('#message-result');
    r.classList.add('hidden');
    fill(r);
    $('#message-input').focus();
  });

  $$('[data-sample-msg]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('#message-input').value = btn.dataset.sampleMsg;
      $('#message-error').textContent = '';
    });
  });

  function markedNodes(text, spans) {
    const out = [];
    let cursor = 0;
    for (const span of spans || []) {
      if (span.start > cursor) out.push(text.slice(cursor, span.start));
      out.push(h('mark', { class: 'risk', title: tl(span.title, span.title_mr, span.title_hi) },
        text.slice(span.start, span.end),
        span.number != null ? h('span', { class: 'mark-num' }, String(span.number)) : null));
      cursor = span.end;
    }
    if (cursor < text.length) out.push(text.slice(cursor));
    return out.length ? out : [document.createTextNode(text)];
  }

  function renderMessageResult(data) {
    const box = $('#message-result');
    box.className = `result level-${data.level}`;
    const nRules = data.flag_matrix ? data.flag_matrix.length : 7;

    const noteItems = (data.findings || []).filter((item) => item.id !== 'none').map((item) => {
      const phrases = (item.matched || '').split(', ').filter(Boolean);
      return h('li', { class: 'note' },
        h('span', { class: 'note-num' + (item.number ? '' : ' is-link'), 'aria-hidden': 'true' }, item.number ? String(item.number) : '!'),
        h('div', {},
          h('strong', { text: tl(item.title, item.title_mr, item.title_hi) }),
          h('p', { text: tl(item.detail, item.detail_mr, item.detail_hi) }),
          phrases.length && item.number
            ? h('p', { class: 'matched' }, t('res_matched') + ' ', phrases.map((phrase, i) => [i ? ' ' : '', h('code', { text: phrase })]))
            : null));
    });

    const flagRows = (data.flag_matrix || []).map((flag) => h('tr', { class: flag.triggered ? 'found' : '' },
      h('td', { text: String(flag.number) }),
      h('td', { text: tl(flag.title, flag.title_mr, flag.title_hi) }),
      h('td', {}, h('span', { class: 'status' },
        flag.triggered ? icon('alert') : icon('check'),
        flag.triggered ? t('flag_found') : t('flag_clear')))));

    const links = data.extracted_urls || [];

    fill(box,
      h('div', { class: 'result-head' },
        h('p', { class: 'level' }, levelIcon(data.level), tl(data.label, data.label_mr, data.label_hi)),
        h('p', { class: 'score-text' }, `${t('res_risk_score')}: ${t('res_out_of', { n: data.score })}`)),
      h('div', { class: 'score-bar', role: 'img', 'aria-label': t('res_out_of', { n: data.score }) },
        h('div', { class: 'score-fill', style: { width: Math.max(data.score, 2) + '%' } })),
      h('p', { text: tl(data.summary, data.summary_mr, data.summary_hi) }),
      h('h3', { text: t('res_marked') }),
      h('div', { class: 'chat' }, h('div', { class: 'chat-bubble' }, markedNodes(data.text, data.highlights || []))),
      h('h3', { text: t('res_notes') }),
      noteItems.length ? h('ol', { class: 'notes' }, noteItems) : h('p', { text: t('res_nothing') }),
      h('h3', { text: t('res_flags', { n: nRules }) }),
      h('table', { class: 'flag-table' },
        h('thead', {}, h('tr', {}, h('th', { text: '#' }), h('th', { text: t('th_flag') }), h('th', { text: t('th_result') }))),
        h('tbody', {}, flagRows)),
      links.length ? h('h3', { text: t('res_links') }) : null,
      links.length
        ? h('ul', { class: 'link-list' }, links.map((url) => h('li', {},
            h('code', { text: url }),
            h('button', { type: 'button', class: 'chip', onclick: () => {
              showView('url');
              $('#url-input').value = url;
              $('#analyse-url').click();
            } }, t('inspect_link')))))
        : null,
      h('p', { class: 'disclaimer', text: tl(data.disclaimer, data.disclaimer_mr, data.disclaimer_hi) }));
  }

  // ---------- 4. URL checker ----------
  $('#analyse-url').addEventListener('click', async () => {
    const input = $('#url-input');
    const val = input.value.trim();
    if (!val) { $('#url-error').textContent = t('err_empty_url'); return; }
    $('#url-error').textContent = '';
    const btn = $('#analyse-url');
    btn.disabled = true;
    btn.textContent = t('checking');
    const result = $('#url-result');
    result.classList.add('hidden');
    try {
      lastUrl = await postJson('/api/check-url', { url: val });
      renderUrlResult(lastUrl);
      result.classList.remove('hidden');
      result.focus();
    } catch (err) {
      $('#url-error').textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.textContent = t('url_btn');
    }
  });

  $('#url-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#analyse-url').click(); });

  $$('[data-sample-url]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('#url-input').value = btn.dataset.sampleUrl;
      $('#url-error').textContent = '';
    });
  });

  function renderUrlResult(data) {
    const box = $('#url-result');
    const a = data.anatomy || {};
    box.className = `result level-${data.level}`;

    const urlLine = h('p', { class: 'url-line' },
      `${a.scheme}://`,
      a.subdomain ? a.subdomain + '.' : '',
      h('span', { class: 'u-domain', text: a.domain || data.hostname }),
      a.path && a.path !== '/' ? a.path : '');

    const parts = [
      [t('part_protocol'), a.scheme_assumed ? t('assumed', { v: a.scheme }) : a.scheme],
      a.subdomain ? [t('part_sub'), a.subdomain] : null,
      [t('part_domain'), a.domain || data.hostname],
      a.tld ? [t('part_tld'), '.' + a.tld] : null,
      [t('part_path'), a.path || '/'],
    ].filter(Boolean);

    const scored = (data.findings || []).filter((f) => f.points > 0);
    const quiet = (data.findings || []).find((f) => !f.points);

    fill(box,
      h('div', { class: 'result-head' },
        h('p', { class: 'level' }, levelIcon(data.level), tl(data.label, data.label_mr, data.label_hi)),
        h('p', { class: 'score-text' }, `${t('res_risk_score')}: ${t('res_out_of', { n: data.score })}`)),
      h('div', { class: 'score-bar', role: 'img', 'aria-label': t('res_out_of', { n: data.score }) },
        h('div', { class: 'score-fill', style: { width: Math.max(data.score, 2) + '%' } })),
      h('p', { text: tl(data.summary, data.summary_mr, data.summary_hi) }),
      data.live_check ? h('p', { class: 'muted small' }, icon('alert'), ' ', t('live_check_note')) : null,
      h('h3', { text: t('url_parts') }),
      urlLine,
      h('p', { class: 'muted small', style: { margin: '8px 0 14px' }, text: t('url_hint') }),
      h('dl', { class: 'parts' }, parts.map(([name, value]) => [h('dt', { text: name }), h('dd', { text: value })])),
      h('h3', { text: t('url_formula_title') }),
      scored.length
        ? h('ul', { class: 'notes' }, scored.map((f) => h('li', { class: 'note' },
            h('span', { class: 'note-num', 'aria-hidden': 'true' }, '+' + f.points),
            h('div', {},
              h('strong', { text: tl(f.title, f.title_mr, f.title_hi) }),
              h('p', { text: tl(f.detail, f.detail_mr, f.detail_hi) })))))
        : h('p', { text: t('url_no_points') }),
      scored.length
        ? h('table', { class: 'calc calc-total' }, h('tbody', {}, h('tr', { class: 'total' },
            h('td', { text: t('url_total') }), h('td', { text: String(data.score) }))))
        : (quiet ? h('p', { class: 'muted', text: tl(quiet.detail, quiet.detail_mr, quiet.detail_hi) }) : null),
      (data.passed || []).length ? h('h3', { text: t('url_passed') }) : null,
      (data.passed || []).length
        ? h('ul', { class: 'pass-list' }, data.passed.map((p) => h('li', {}, icon('check'), tl(p.text, p.text_mr, p.text_hi))))
        : null,
      h('p', { class: 'disclaimer', text: tl(data.disclaimer, data.disclaimer_mr, data.disclaimer_hi) }));
  }

  // ---------- 5. Password lab ----------
  const COMMON_WORDS = ['password','pass','secret','login','welcome','qwerty','letmein','admin','user','test','abc','123','iloveyou'];
  const WORD_LIST = 'able,acid,aged,also,area,army,away,baby,back,ball,band,bank,base,bath,bear,beat,been,bell,best,bird,bite,blue,body,bomb,bond,bone,book,born,both,bowl,bulk,burn,busy,calm,came,card,care,cart,case,cash,cast,cave,cell,chat,chin,chip,city,clam,clan,clay,clip,club,coal,coat,code,coil,cold,come,cool,cope,copy,cord,core,corn,cost,coup,crew,crop,cure,cute,dark,data,date,dawn,days,dead,deal,dean,dear,debt,deck,deep,deer,deny,desk,diet,dirt,disk,dive,dock,done,door,dose,down,draw,drew,drop,drug,drum,dual,dusk,dust,each,earn,ease,east,easy,edge,else,emit,epic,even,ever,evil,exam,exit,face,fact,fade,fail,fair,fall,fame,farm,fast,fate,feel,fell,file,fill,film,find,fine,fire,firm,fish,fist,flag,flat,flew,flip,flow,foam,fold,fond,font,food,foot,ford,fork,form,fort,foul,four,free,from,fuel,full,fund,fury,fuse,gain,game,gate,gaze,gear,germ,gift,give,glad,glow,glue,goal,goes,gold,golf,gone,good,grab,gram,gray,grew,grid,grim,grip,grit,grow,gulf,guru,half,hall,halo,halt,hand,hang,hard,harm,harp,hash,hate,have,head,heal,heap,heat,heel,help,herb,here,hero,hide,high,hill,hint,hire,hold,hole,holy,home,hook,hope,hose,host,hour,hull,hurt,icon,idea,idle,inch,into,iris,iron,isle,item,jail,java,join,joke,jump,just,keen,keep,kern,kick,kind,king,knit,know,lack,lady,lake,lamp,land,lane,lash,last,late,lead,lean,left,lens,lift,like,lime,line,link,lion,list,live,load,lock,loft,logo,lone,long,look,loop,lore,loss,lost,loud,love,luck,lung,lure,lurk,made,main,make,mall,mane,many,mark,mars,mast,math,maze,meat,meet,melt,menu,mesh,mild,milk,mill,mind,mine,mint,miss,mist,mode,mold,moon,more,most,move,much,musk,nail,name,navy,near,neck,need,nest,news,next,nice,node,none,norm,note,noun,obey,once,only,open,orca,oryx,oval,over,owns,pace,pack,page,pain,palm,park,part,past,path,peak,peel,peer,pick,pile,pine,ping,pink,pipe,plan,play,plea,plot,plug,plus,poem,poet,pole,poll,pond,pool,poor,port,pose,post,pour,prey,prod,prop,pull,pump,pure,push,quad,rack,rail,rain,rake,ramp,rank,rate,read,real,reed,reel,rely,rent,rest,rice,rich,ride,ring,rise,risk,road,rock,role,roll,roof,root,rope,rose,ruin,rule,rush,rust,safe,saga,sail,sake,salt,same,sand,save,seal,seed,seek,self,sell,semi,send,shed,ship,shop,shot,show,sick,sigh,silk,sing,sink,site,size,skip,slab,slam,slip,slot,slow,snow,soak,soar,sock,sofa,soil,sole,soma,some,song,sort,soul,span,spin,spot,spur,stem,step,stop,stub,such,suit,sure,surf,swap,sync,tail,talk,tall,tank,tape,task,team,tear,tech,tell,tent,text,them,then,thin,this,thus,tick,tide,tier,till,time,tiny,tire,toll,tomb,tone,tool,torn,tour,town,trap,trek,trim,trip,true,tube,tune,turf,turn,type,ugly,undo,unit,upon,urge,used,user,vain,vale,vast,veil,vein,very,vest,view,vine,void,volt,vote,wade,wage,wake,walk,wall,want,ward,warm,warp,wash,wave,weak,weld,well,went,were,west,when,whip,whom,wide,wild,will,wind,wine,wire,wise,wish,with,wolf,wood,word,wore,work,worm,worn,wrap,writ,yard,year,yell,your,zero,zone,zoom'.split(',');

  const pwInput = $('#password-input');
  const toggleBtn = $('#toggle-password');
  const strengthFill = $('#strength-fill');
  const strengthLabel = $('#strength-label');
  const strengthNote = $('#strength-note');
  const warnList = $('#password-warnings');
  const feedList = $('#password-feedback');

  function syncPasswordToggle() {
    if (!toggleBtn) return;
    toggleBtn.textContent = pwInput.type === 'password' ? t('show') : t('hide');
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      pwInput.type = pwInput.type === 'password' ? 'text' : 'password';
      syncPasswordToggle();
    });
  }

  function estimateEntropy(pw) {
    let bits = 0;
    for (const ch of pw) {
      const c = ch.codePointAt(0);
      if (c >= 97 && c <= 122) bits += 3;
      else if (c >= 65 && c <= 90) bits += 3;
      else if (c >= 48 && c <= 57) bits += 3.3;
      else bits += 5;
    }
    return Math.round(bits);
  }

  function auditPassword(pw) {
    const warnings = [];
    const checks = {
      len: pw.length >= 12,
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      digit: /\d/.test(pw),
      symbol: /[^a-zA-Z0-9]/.test(pw),
      plain: true,
    };
    if (COMMON_WORDS.some((w) => pw.toLowerCase().includes(w))) {
      warnings.push(t('w_common'));
      checks.plain = false;
    }
    if (/(.)\1\1/.test(pw)) warnings.push(t('w_repeat'));
    if (/(?:0123|1234|2345|3456|4567|5678|6789|qwer|wert|erty|rtyui|asdf|sdfg|zxcv)/.test(pw.toLowerCase())) warnings.push(t('w_seq'));
    return { warnings, checks };
  }

  function updatePasswordAudit() {
    if (!pwInput) return;
    const pw = pwInput.value;
    if (!pw) {
      strengthFill.style.width = '0%';
      strengthFill.className = 'meter-fill';
      strengthLabel.textContent = t('pw_untested');
      strengthNote.textContent = '';
      fill(warnList);
      warnList.classList.add('hidden');
      fill(feedList);
      return;
    }
    const bits = estimateEntropy(pw);
    const { warnings, checks } = auditPassword(pw);
    const penalty = warnings.length * 12;
    const effective = Math.max(0, bits - penalty);
    let level, label, pct;
    if (effective < 28) { level = 'weak'; label = t('pw_weak'); pct = 15; }
    else if (effective < 45) { level = 'fair'; label = t('pw_fair'); pct = 40; }
    else if (effective < 65) { level = 'good'; label = t('pw_good'); pct = 70; }
    else { level = 'strong'; label = t('pw_strong'); pct = 100; }

    const meterColor = level === 'weak' ? 'var(--high)' : level === 'fair' ? 'var(--mid)' : 'var(--low)';
    strengthFill.style.width = pct + '%';
    strengthFill.style.backgroundColor = meterColor;
    strengthFill.className = 'meter-fill';
    strengthLabel.textContent = label;
    const shownBits = generated && generated.value === pw ? generated.bits : bits;
    strengthNote.textContent = generated && generated.value === pw ? t('pw_generated', { bits: shownBits }) : t('pw_bits', { bits: shownBits });

    fill(warnList, ...warnings.map((w) => h('li', {}, icon('alert'), w)));
    warnList.classList.toggle('hidden', warnings.length === 0);
    fill(feedList, ...Object.entries(checks).map(([key, ok]) =>
      h('li', { class: ok ? 'ok' : '' }, icon(ok ? 'check' : 'x'), t('c_' + key))
    ));
  }

  if (pwInput) pwInput.addEventListener('input', () => { generated = null; updatePasswordAudit(); });

  const genBtn = $('#generate-passphrase');
  if (genBtn) {
    genBtn.addEventListener('click', () => {
      const arr = new Uint32Array(8);
      crypto.getRandomValues(arr);
      const words = [];
      const listLen = WORD_LIST.length;
      for (let i = 0; i < 6; i++) {
        words.push(WORD_LIST[arr[i] % listLen]);
      }
      const digits = String(arr[6] % 100).padStart(2, '0');
      const phrase = words.join('-') + '-' + digits;
      const bits = Math.round(6 * Math.log2(listLen) + Math.log2(100));
      generated = { value: phrase, bits };
      pwInput.value = phrase;
      pwInput.type = 'text';
      syncPasswordToggle();
      updatePasswordAudit();
    });
  }

  // ---------- 6. Quiz ----------
  // Phase selector
  $$('.seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      sessionPhase = btn.dataset.phase;
      $$('.seg').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.phase === sessionPhase)));
    });
  });

  async function startQuiz() {
    lastQuizResult = null;
    try {
      const response = await fetch('/api/quiz');
      if (!response.ok) throw new Error();
      questions = (await response.json()).questions;
      answers = Array(questions.length).fill(null);
      currentQ = 0;
      renderQuestion();
    } catch {
      fill($('#quiz-content'), h('p', { class: 'error-text', text: t('q_loadfail') }));
    }
  }

  function renderQuestion() {
    const q = questions[currentQ];
    const picked = answers[currentQ];
    const locked = picked !== null;
    const isLast = currentQ === questions.length - 1;
    const options = tl(q.options, q.options_mr, q.options_hi) || q.options;
    const explanation = tl(q.explanation, q.explanation_mr, q.explanation_hi) || q.explanation;
    const questionText = tl(q.question, q.question_mr, q.question_hi) || q.question;

    $('#quiz-progress-label').textContent = t('q_progress', { n: currentQ + 1, total: questions.length });
    fill($('#quiz-steps'), ...questions.map((item, i) => {
      let cls = 'quiz-dot';
      if (i === currentQ) cls += ' now';
      else if (answers[i] !== null) cls += answers[i] === item.answer ? ' done' : ' wrong';
      return h('div', { class: cls });
    }));

    const optionButtons = options.map((text, i) => {
      let cls = 'option';
      if (locked) {
        if (i === q.answer) cls += ' opt-correct';
        else if (i === picked) cls += ' opt-wrong';
        else cls += ' opt-dim';
      }
      return h('button', { type: 'button', class: cls, disabled: locked, onclick: () => {
        answers[currentQ] = i;
        renderQuestion();
        const fb = $('#quiz-feedback');
        if (fb) fb.focus({ preventScroll: true });
      } },
      h('span', { class: 'opt-letter', 'aria-hidden': 'true' }, 'ABCD'[i]),
      h('span', { class: 'opt-text', text }),
      locked && i === q.answer ? h('span', { class: 'opt-mark' }, icon('check')) : null,
      locked && i === picked && i !== q.answer ? h('span', { class: 'opt-mark' }, icon('x')) : null);
    });

    fill($('#quiz-content'),
      h('h2', { class: 'q-title', id: 'q-title', text: questionText }),
      h('div', { class: 'options', role: 'group', 'aria-labelledby': 'q-title' }, optionButtons),
      locked
        ? h('div', { class: 'feedback ' + (picked === q.answer ? 'ok' : 'bad'), id: 'quiz-feedback', role: 'status', tabindex: '-1' },
            h('strong', { text: picked === q.answer ? t('q_correct') : t('q_wrong') }),
            h('p', { style: { margin: '4px 0 0' }, text: explanation }))
        : h('p', { class: 'muted', style: { marginTop: '14px' }, text: t('q_pick') }),
      h('div', { class: 'quiz-nav' },
        h('button', { type: 'button', class: 'btn btn-quiet', disabled: currentQ === 0, text: t('q_back'), onclick: () => { currentQ--; renderQuestion(); } }),
        h('button', { type: 'button', class: 'btn btn-primary', id: 'quiz-next', disabled: !locked, text: isLast ? t('q_submit') : t('q_next'), onclick: () => {
          if (isLast) submitQuiz(); else { currentQ++; renderQuestion(); }
        } })));
  }

  async function submitQuiz() {
    const button = $('#quiz-next');
    button.disabled = true;
    button.textContent = t('q_saving');
    const anonCode = ($('#anon-code-input') || {}).value?.trim() || null;
    const sessionCode = ($('#session-code-input') || {}).value?.trim() || null;
    try {
      const payload = { answers, session_phase: sessionPhase };
      if (anonCode) payload.anon_code = anonCode;
      if (sessionCode) payload.session_code = sessionCode;
      const data = await postJson('/api/quiz/submit', payload);
      lastQuizResult = data;
      renderQuizResult(data);
      loadStats();
    } catch (err) {
      button.disabled = false;
      button.textContent = t('q_submit');
      $('#quiz-content').append(h('p', { class: 'error-text', role: 'alert', text: err.message }));
    }
  }

  function renderQuizResult(data) {
    const pct = Math.round((data.score / data.total) * 100);
    $('#quiz-progress-label').textContent = t('q_done');
    fill($('#quiz-steps'), ...data.review.map((item) => h('div', { class: 'quiz-dot ' + (item.is_correct ? 'done' : 'wrong') })));

    fill($('#quiz-content'),
      h('h2', { class: 'score-line', text: t('q_score', { score: data.score, total: data.total, pct }) }),
      h('p', { class: 'muted', text: t('q_saved', { phase: t('phase_' + data.session_phase) }) }),
      h('div', { class: 'btn-row' },
        h('button', { type: 'button', class: 'btn btn-primary', text: t('q_retake'), onclick: startQuiz }),
        h('button', { type: 'button', class: 'btn btn-quiet', text: t('q_see_results'), onclick: () => showView('dashboard') })),
      h('div', { class: 'review' }, data.review.map((item, i) => {
        const qText = tl(item.question, item.question_mr, item.question_hi) || item.question;
        const exp = tl(item.explanation, item.explanation_mr, item.explanation_hi) || item.explanation;
        return h('div', { class: 'review-item' },
          h('strong', { text: `${i + 1}. ${qText}` }),
          h('span', { class: 'verdict ' + (item.is_correct ? 'ok' : 'bad') }, icon(item.is_correct ? 'check' : 'x'), item.is_correct ? t('ok_label') : t('bad_label')),
          h('p', { text: exp }));
      })));
  }

  // ---------- 7. Guide, checklist, pledge ----------
  const checkboxes = $$('.safety-check');
  function updateChecklist() {
    const count = checkboxes.filter((c) => c.checked).length;
    const badge = $('#checklist-status');
    badge.textContent = t('chk_status', { n: count, total: checkboxes.length });
    badge.classList.toggle('done', count === checkboxes.length);
  }
  checkboxes.forEach((c) => c.addEventListener('change', updateChecklist));

  function printWith(mode) {
    document.body.dataset.printing = mode;
    window.print();
  }
  window.addEventListener('afterprint', () => { delete document.body.dataset.printing; });
  $('#print-guide').addEventListener('click', () => printWith('guide'));
  $('#print-poster').addEventListener('click', () => printWith('poster'));

  $('#copy-evidence').addEventListener('click', async () => {
    const status = $('#copy-status');
    try {
      await navigator.clipboard.writeText(I18N[lang].evidence_lines.join('\n'));
      status.textContent = t('copied');
    } catch {
      status.textContent = t('copy_fail');
    }
  });

  const pledgeBtn = $('#take-pledge');
  function renderPledgeState() {
    const done = store.get('cs_pledged') === '1';
    pledgeBtn.disabled = done;
    pledgeBtn.textContent = done ? t('pledge_already') : t('pledge_btn');
  }
  pledgeBtn.addEventListener('click', async () => {
    pledgeBtn.disabled = true;
    const sessionCode = ($('#session-code-input') || {}).value?.trim() || null;
    try {
      const payload = {};
      if (sessionCode) payload.session_code = sessionCode;
      const data = await postJson('/api/pledge', payload);
      store.set('cs_pledged', '1');
      $('#pledge-message').textContent = t('pledge_done', { n: data.pledges });
      renderPledgeState();
      loadStats();
    } catch {
      $('#pledge-message').textContent = t('err_pledge');
      pledgeBtn.disabled = false;
    }
  });

  // ---------- 8. Report a scam ----------
  const reportForm = $('#report-scam-form');
  if (reportForm) {
    reportForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('#report-submit-btn');
      const status = $('#report-status');
      btn.disabled = true;
      status.textContent = '';
      const category = $('#report-category').value;
      const description = $('#report-description').value.trim();
      const language = $('#report-language').value;
      const sessionCode = ($('#session-code-input') || {}).value?.trim() || null;
      if (!description) {
        status.textContent = t('report_err');
        btn.disabled = false;
        return;
      }
      try {
        const payload = { category, description, language };
        if (sessionCode) payload.session_code = sessionCode;
        const data = await postJson('/api/report-scam', payload);
        status.textContent = t('report_done', { n: data.total_reports });
        reportForm.reset();
      } catch {
        status.textContent = t('report_err');
      } finally {
        btn.disabled = false;
      }
    });
  }

  function populateReportCategories() {
    const sel = $('#report-category');
    if (!sel) return;
    const cats = t('report_cats');
    if (!cats || typeof cats !== 'object' || Array.isArray(cats)) return;
    const current = sel.value;
    fill(sel, ...Object.entries(cats).map(([value, label]) => h('option', { value, text: label })));
    if (current && [...sel.options].some((opt) => opt.value === current)) sel.value = current;
  }

  // ---------- 9. Results / Dashboard ----------
  async function loadStats() {
    try {
      const response = await fetch('/api/stats');
      if (!response.ok) return;
      lastStats = await response.json();
      renderDashboard(lastStats);
    } catch { /* leave the page as it is */ }
  }

  function barRow(label, value, percent, fillClass) {
    return h('div', {},
      h('div', { class: 'bar-label' }, h('span', { text: label }), h('span', { text: String(value) })),
      h('div', { class: 'bar-track' }, h('div', { class: 'bar-fill ' + fillClass, style: { width: Math.max(0, Math.min(100, percent)) + '%' } })));
  }

  function renderDashboard(stats) {
    $('#pledge-total').textContent = String(stats.pledges ?? 0);
    const hasData = stats.attempts > 0;
    const withN = (avg, n) => (n > 1 ? t('sum_with_n', { v: avg, n }) : n === 1 ? t('sum_with_one', { v: avg }) : t('sum_none'));
    const delta = stats.improvement_delta;
    const paired = stats.paired_improvement;
    const pairedN = stats.paired_count || 0;

    const rows = [
      [t('sum_attempts'), String(stats.attempts)],
      [t('sum_avg'), hasData ? `${stats.average_percentage}%` : t('sum_none')],
      [t('sum_pre'), withN(stats.pre_average, stats.pre_attempts)],
      [t('sum_post'), withN(stats.post_average, stats.post_attempts)],
      [t('sum_change'), delta === null || delta === undefined ? t('sum_none') : t('sum_pp', { v: (delta > 0 ? '+' : '') + delta })],
      [t('sum_paired'), paired === null || paired === undefined
        ? t('sum_none')
        : `${t('sum_pp', { v: (paired > 0 ? '+' : '') + paired })} (${t('sum_paired_n', { n: pairedN })})`],
      [t('sum_pledges'), String(stats.pledges)],
    ];
    fill($('#dash-summary'),
      hasData ? null : h('p', { class: 'empty-state', text: t('empty_stats') }),
      h('table', { class: 'data-table', style: hasData ? {} : { marginTop: '14px' } },
        h('tbody', {}, rows.map(([name, value]) => h('tr', {}, h('th', { scope: 'row', text: name }), h('td', { text: value }))))));

    // Before/after bar chart
    fill($('#chart-impact'),
      h('div', { class: 'bars' },
        barRow(stats.pre_attempts === 1 ? t('chart_pre_one') : t('chart_pre', { n: stats.pre_attempts }), `${stats.pre_average}%`, stats.pre_average, 'fill-pre'),
        barRow(stats.post_attempts === 1 ? t('chart_post_one') : t('chart_post', { n: stats.post_attempts }), `${stats.post_average}%`, stats.post_average, 'fill-post')),
      h('p', { class: 'muted small', style: { marginTop: '12px' },
        text: delta === null || delta === undefined
          ? t('chart_note_none')
          : t('chart_note', { d: (delta > 0 ? '+' : '') + delta }) }),
      paired !== null && paired !== undefined
        ? h('p', { class: 'muted small', text: t('chart_paired_note', { d: (paired > 0 ? '+' : '') + paired, n: pairedN }) })
        : null,
    );

    // Score distribution
    const dist = stats.distribution || { low: 0, medium: 0, high: 0 };
    const total = Math.max(dist.low + dist.medium + dist.high, 1);
    const pct = (n) => (n * 100) / total;
    fill($('#chart-distribution'), h('div', { class: 'bars' },
      barRow(t('band_high'), dist.high, pct(dist.high), 'fill-post'),
      barRow(t('band_mid'), dist.medium, pct(dist.medium), 'fill-pre'),
      barRow(t('band_low'), dist.low, pct(dist.low), 'fill-low')));

    // Recent scores column chart
    const recent = stats.recent_scores || [];
    const colour = { pre: 'var(--mid)', post: 'var(--low)', general: 'var(--ink-2)' };
    fill($('#chart-recent'), ...(recent.length ? [
      h('h3', { text: t('recent_title', { n: recent.length }) }),
      h('div', { class: 'columns' }, recent.map((r) => h('div', { class: 'col', title: `${r.percentage}% (${t('ph_' + r.phase)})` },
        h('div', { class: 'col-bar', style: { height: r.percentage + '%', background: colour[r.phase] || colour.general } }),
        h('span', { text: r.percentage + '%' })))),
      h('div', { class: 'legend' }, ['pre', 'post', 'general'].map((p) => h('span', { style: { '--c': colour[p] }, text: t('ph_' + p) }))),
    ] : []));

    // Per-question breakdown
    const qStats = stats.question_stats || [];
    const qContainer = $('#chart-questions');
    if (qContainer && qStats.length) {
      fill(qContainer,
        h('h3', { text: t('chart_q_title') }),
        h('p', { class: 'muted small', text: t('chart_q_note') }),
        h('div', { class: 'bars' }, ...qStats.map((qs) => {
          const pctQ = qs.correct_pct !== null ? qs.correct_pct : 0;
          const fillCls = pctQ >= 75 ? 'fill-post' : pctQ >= 50 ? 'fill-pre' : 'fill-low';
          const full = qs.question || '';
          const cut = full.length > 55 ? `${full.slice(0, 55).trimEnd()}…` : full;
          const label = `Q${qs.index + 1}: ${cut}`;
          return barRow(label, qs.correct_pct !== null ? pctQ + '%' : t('sum_none'), pctQ, fillCls);
        })),
      );
    }
  }

  // ---------- 10. Teacher mode ----------
  const teacherCreateForm = $('#teacher-create-form');
  if (teacherCreateForm) {
    teacherCreateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('#teacher-create-btn');
      const status = $('#teacher-create-status');
      btn.disabled = true;
      status.textContent = '';
      const pin = $('#teacher-pin').value.trim();
      const label = $('#teacher-label').value.trim();
      try {
        const data = await postJson('/api/session/create', { pin, label });
        status.textContent = t('teacher_created', { code: data.session_code });
        status.classList.add('ok-text');
        teacherCreateForm.reset();
      } catch (err) {
        status.textContent = err.message || t('teacher_err');
        status.classList.remove('ok-text');
      } finally {
        btn.disabled = false;
      }
    });
  }

  const teacherLoadBtn = $('#teacher-load-btn');
  if (teacherLoadBtn) {
    teacherLoadBtn.addEventListener('click', async () => {
      const code = $('#teacher-view-code').value.trim();
      const pin = $('#teacher-view-pin').value.trim();
      const status = $('#teacher-view-status');
      status.textContent = '';
      if (!code || !pin) { status.textContent = t('teacher_err'); return; }
      teacherLoadBtn.disabled = true;
      try {
        const url = `/api/session/stats?session_code=${encodeURIComponent(code)}&pin=${encodeURIComponent(pin)}`;
        const res = await fetch(url);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || t('teacher_err'));
        lastStats = data;
        renderDashboard(data);
        // Show export / reset buttons now that we have credentials
        const exportBtn = $('#teacher-export-btn');
        const resetBtn = $('#teacher-reset-btn');
        if (exportBtn) {
          exportBtn.onclick = () => {
            window.location.href = `/api/export/csv?session_code=${encodeURIComponent(code)}&pin=${encodeURIComponent(pin)}`;
          };
          exportBtn.disabled = false;
        }
        if (resetBtn) {
          resetBtn.onclick = async () => {
            if (!confirm(t('teacher_reset_confirm'))) return;
            resetBtn.disabled = true;
            try {
              await postJson('/api/session/reset', { session_code: code, pin });
              status.textContent = t('teacher_reset_done');
              loadStats();
            } catch {
              status.textContent = t('teacher_reset_err');
            } finally {
              resetBtn.disabled = false;
            }
          };
          resetBtn.disabled = false;
        }
        status.textContent = '';
        showView('dashboard');
      } catch (err) {
        status.textContent = err.message || t('teacher_err');
      } finally {
        teacherLoadBtn.disabled = false;
      }
    });
  }

  // ---------- 11. QR poster ----------
  function renderQrNote() {
    const note = $('#qr-network-note');
    if (!note) return;
    note.textContent = qrNoteState ? t(qrNoteState.key, qrNoteState.vars) : '';
  }

  async function loadQr(target) {
    const error = $('#qr-error');
    error.textContent = '';
    try {
      const response = await fetch('/api/qr?url=' + encodeURIComponent(target));
      if (!response.ok) {
        let message = t('qr_fail');
        try { message = (await response.json()).error || message; } catch { /* keep default */ }
        throw new Error(message);
      }
      $('#qr-svg-container').innerHTML = await response.text();
      $('#qr-caption').textContent = target;
    } catch (err) {
      error.textContent = err.message;
    }
  }

  async function initQr() {
    if (qrReady) return;
    qrReady = true;
    let target = location.origin + '/';
    const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(location.hostname);
    try { networkInfo = await (await fetch('/api/network')).json(); } catch { networkInfo = null; }
    if (loopback && networkInfo) {
      if (networkInfo.lan_url && networkInfo.listening_on_network) {
        target = networkInfo.lan_url;
        qrNoteState = { key: 'qr_net_ok', vars: { url: networkInfo.lan_url } };
      } else if (!networkInfo.listening_on_network) {
        qrNoteState = { key: 'qr_net_off' };
      }
    }
    $('#qr-url-input').value = target;
    renderQrNote();
    loadQr(target);
  }

  $('#update-qr').addEventListener('click', () => {
    const value = $('#qr-url-input').value.trim();
    if (!value) { $('#qr-error').textContent = t('qr_enter'); return; }
    qrNoteState = /^(https?:\/\/)?(localhost|127\.|\[?::1)/i.test(value) ? { key: 'qr_loopback' } : null;
    renderQrNote();
    loadQr(value);
  });

  // ---------- Start ----------
  populateReportCategories();
  applyLanguage(lang);
  loadStats();
  startQuiz();
  routeFromHash();
})();
