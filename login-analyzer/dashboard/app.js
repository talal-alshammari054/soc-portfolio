'use strict';

// The dashboard only ever reads the demo results produced by:
//   python login_analyzer.py --sample --export-json
const DATA_URL = 'data/sample_results.json';

const STATUS = {
  critical: { label: 'خطير', icon: '🔴', color: '#d64545' },
  attention: { label: 'يحتاج انتباه', icon: '🟡', color: '#e0a526' },
  normal: { label: 'طبيعي', icon: '🟢', color: '#2f9e64' },
};
const SEVERITY_ORDER = ['critical', 'attention', 'normal'];
const TILE_ORDER = ['normal', 'attention', 'critical'];

const EVENT_NAMES = {
  4624: 'دخول ناجح',
  4625: 'محاولة دخول فاشلة',
  4634: 'خروج من الجهاز',
  4648: 'دخول بحساب شخص ثاني',
  4672: 'دخول بصلاحيات مدير',
  4720: 'إنشاء حساب جديد',
  4722: 'تفعيل حساب',
  4725: 'تعطيل حساب',
  4726: 'حذف حساب',
  4732: 'إضافة مستخدم لمجموعة',
  4740: 'قفل حساب',
  4767: 'فتح حساب مقفول',
  1102: 'مسح سجل الأمان',
};

// How the person logged on (LogonType), in plain words
const LOGON_HOW = {
  2: 'وهو جالس قدام الجهاز',
  3: 'عن طريق الشبكة',
  7: 'بعد ما فتح قفل الشاشة',
  10: 'عن بُعد (سطح المكتب البعيد)',
  11: 'بكلمة سر محفوظة في الجهاز',
};

// Why a logon failed (SubStatus), in plain words
const FAILURE_REASONS = {
  '0xc000006a': 'كلمة السر غلط',
  '0xc0000064': 'اسم المستخدم غير موجود أصلاً',
  '0xc0000234': 'الحساب مقفول',
  '0xc0000072': 'الحساب معطّل',
  '0xc0000071': 'كلمة السر منتهية',
  '0xc0000193': 'الحساب منتهي',
  '0xc000006f': 'المحاولة خارج الأوقات المسموحة',
};

const ADMIN_SCARY = 'نعم، انتبه. المدير يقدر يسوي أي شي في الجهاز: يثبّت برامج، ويقرأ كل الملفات، ويطفي الحماية. وهذي من أول الأشياء اللي يسويها المخترق.';
const ADMIN_TODO = 'تأكد فوراً إن هذي الإضافة مطلوبة. وإذا ما أحد يعرف عنها، شيل الصلاحية وبلّغ فريق الأمن.';
const CLEAR_SCARY = 'نعم، وبقوة. مسح السجل نادر جداً في الشغل العادي، والمخترقين يسوونه عشان يمسحون آثارهم.';
const CLEAR_TODO = 'اعتبرها حادثة أمنية: بلّغ فريق الأمن فوراً، ولا تطفي الجهاز.';

const state = { status: 'all', type: 'all' };
let DATA = null;
const alertsById = new Map();
const eventsById = new Map();

const $ = (selector) => document.querySelector(selector);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Names, IPs and other Latin text are isolated so they don't break the RTL line
const nm = (value) => `<bdi class="name">${esc(value)}</bdi>`;
const nameList = (values) => values.map(nm).join('، ');

const dateOf = (iso) => iso.slice(0, 10);
const clock = (iso) => iso.slice(11, 16);
const fullTime = (iso) => `${iso.slice(0, 10)} ${iso.slice(11, 19)} (UTC${iso.slice(19)})`;

// Arabic counted nouns: 3-10 take the plural, everything else the singular
const counted = (n, singular, plural) => `${n} ${n >= 3 && n <= 10 ? plural : singular}`;

function durationText(seconds) {
  if (seconds < 60) return counted(seconds, 'ثانية', 'ثواني');
  const minutes = Math.round(seconds / 60);
  if (minutes === 1) return 'دقيقة';
  if (minutes === 2) return 'دقيقتين';
  return counted(minutes, 'دقيقة', 'دقايق');
}

const fromText = (source) => (source === 'local'
  ? 'من نفس الجهاز'
  : `من جهاز ثاني عنوانه ${nm(source)}`);

// ---------------------------------------------------------------------------
// Plain-language explanations: what happened / is it scary / what to do
// ---------------------------------------------------------------------------
function explainEvent(e) {
  const u = nm(e.user);
  const a = nm(e.actor);
  const how = LOGON_HOW[e.logon_type] ? ` ${LOGON_HOW[e.logon_type]}` : '';

  switch (e.event_id) {
    case 4624:
      return {
        title: 'دخول ناجح',
        what: `الحساب ${u} دخل على الجهاز بنجاح${how}${e.source !== 'local' ? `، ${fromText(e.source)}` : ''}.`,
        scary: 'لا. هذا دخول عادي يصير كل يوم.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 4625:
      return {
        title: 'محاولة دخول فاشلة',
        what: `أحد حاول يدخل بحساب ${u} ${fromText(e.source)} وما نجح. السبب: ${FAILURE_REASONS[e.failure_code] ?? 'سبب ثاني'}.`,
        scary: 'غالباً لا. الناس يغلطون في كلمة السر كثير. لكن لو تكررت المحاولات في وقت قصير، ممكن يكون أحد يحاول يخمّن كلمة السر.',
        todo: 'إذا كانت مرة وحدة ما يحتاج شي. وإذا تكررت، تأكد من صاحب الحساب.',
      };
    case 4634:
      return {
        title: 'خروج من الجهاز',
        what: `الحساب ${u} طلع من جلسته.`,
        scary: 'لا. هذا طبيعي، مثل ما تقفل الباب وراك.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 4648:
      return {
        title: 'دخول بحساب شخص ثاني',
        what: `الحساب ${a} استخدم اسم وكلمة سر الحساب ${u} عشان يوصل إلى ${e.target_server ? nm(e.target_server) : 'جهاز ثاني'}.`,
        scary: 'ممكن يكون عادي، مثل موظف تقنية يشغّل برنامج بصلاحيات أعلى. لكن المخترقين بعد يسوونه لما يسرقون كلمة سر وينتقلون فيها بين الأجهزة.',
        todo: `اسأل ${a}: هل أنت اللي سويت هذا؟ وليش احتجت حساب ${u}؟`,
      };
    case 4672:
      return {
        title: 'دخول بصلاحيات مدير',
        what: `الحساب ${u} دخل وعنده صلاحيات مدير، يعني يقدر يغيّر أي شي في الجهاز.`,
        scary: 'عادةً لا. هذا يصير كل مرة يدخل فيها حساب مدير. المهم إن الحساب نفسه معروف ومسموح له.',
        todo: 'تأكد إن هذا الحساب من الحسابات المعروفة اللي لها صلاحيات مدير.',
      };
    case 4720:
      return {
        title: 'إنشاء حساب جديد',
        what: `${a} سوّى حساب جديد اسمه ${u}.`,
        scary: 'يعتمد. إنشاء الحسابات شغل طبيعي لقسم التقنية، لكن المخترق بعد يسوي لنفسه حساب عشان يرجع للجهاز متى ما بغى.',
        todo: 'تأكد إن فيه طلب رسمي لهذا الحساب، وإن اللي سوّاه مسموح له.',
      };
    case 4722:
      return {
        title: 'تفعيل حساب',
        what: `${a} فعّل الحساب ${u}، فصار يقدر يُستخدم للدخول.`,
        scary: 'غالباً عادي. لكن لو حساب قديم ومقفول من زمان انفتح فجأة، لازم ينسأل عنه.',
        todo: 'تأكد إن تفعيل الحساب كان مطلوب.',
      };
    case 4725:
      return {
        title: 'تعطيل حساب',
        what: `${a} عطّل الحساب ${u}، فما عاد أحد يقدر يدخل فيه.`,
        scary: 'غالباً لا. يصير لما موظف يترك الشغل. لكن لو تعطّل حساب مهم فجأة، ممكن أحد يحاول يعطّل الشغل.',
        todo: 'تأكد إن التعطيل مقصود.',
      };
    case 4726:
      return {
        title: 'حذف حساب',
        what: `${a} حذف الحساب ${u} نهائياً.`,
        scary: 'غالباً تنظيف عادي للحسابات القديمة. لكن المخترق ممكن يحذف حساب سوّاه عشان يخفي أثره.',
        todo: 'تأكد إن الحذف كان مطلوب، وإن الحساب ما كان له استخدام مشبوه قبل.',
      };
    case 4732:
      if (e.is_admin_group) {
        return {
          title: 'إضافة مستخدم للمدراء',
          what: `${a} أعطى الحساب ${u} صلاحيات مدير الجهاز.`,
          scary: ADMIN_SCARY,
          todo: ADMIN_TODO,
        };
      }
      return {
        title: 'إضافة مستخدم لمجموعة',
        what: `${a} أضاف الحساب ${u} لمجموعة ${nm(e.group)}.`,
        scary: 'يعتمد على المجموعة. بعض المجموعات تعطي صلاحيات زيادة.',
        todo: 'تأكد إن الإضافة مطلوبة.',
      };
    case 4740:
      return {
        title: 'قفل حساب',
        what: `الحساب ${u} انقفل لأن أحد غلط في كلمة السر أكثر من مرة.`,
        scary: 'ممكن يكون صاحب الحساب نسى كلمة السر، وممكن يكون أحد يحاول يخمّنها.',
        todo: 'تواصل مع صاحب الحساب واسأله: هل كنت أنت؟',
      };
    case 4767:
      return {
        title: 'فتح حساب مقفول',
        what: `${a} فتح قفل الحساب ${u}.`,
        scary: 'لا. غالباً قسم التقنية ساعد الموظف يرجع لحسابه.',
        todo: 'تأكد إن صاحب الحساب هو اللي طلب فتحه.',
      };
    case 1102:
      return {
        title: 'مسح سجل الأمان',
        what: `${u} مسح سجل الأمان في الجهاز. هذا السجل مثل كاميرا المراقبة: يسجّل مين دخل ووش سوّى.`,
        scary: CLEAR_SCARY,
        todo: CLEAR_TODO,
      };
    default:
      return { title: e.name, what: esc(e.name), scary: '', todo: '' };
  }
}

function explainAlert(a) {
  const u = nm(a.users[0] ?? '');
  const actor = nm(a.actor);
  const duration = durationText(a.duration_seconds);

  switch (a.kind) {
    case 'brute_force':
      return {
        title: 'أحد يحاول يخمّن كلمة السر',
        what: `جهاز عنوانه ${nm(a.source)} حاول يدخل ${counted(a.count, 'مرة', 'مرات')} خلال ${duration} وفشل، على الحسابات: ${nameList(a.users)}.`,
        scary: 'نعم. ما فيه إنسان يغلط بهالسرعة. هذا غالباً برنامج يجرّب كلمات سر وحدة ورا الثانية.',
        todo: 'امنع هذا العنوان من الوصول للجهاز، وتأكد إن كلمات السر قوية.',
      };
    case 'success_after_failures':
      return {
        title: 'نجح الدخول بعد محاولات فاشلة كثيرة',
        what: `بعد ${counted(a.count - 1, 'محاولة فاشلة', 'محاولات فاشلة')} على حساب ${u}، نجح الدخول ${fromText(a.source)}.`,
        scary: 'نعم، وهذا من أخطر التنبيهات. معناه إن اللي كان يخمّن كلمة السر غالباً وصل لها.',
        todo: 'غيّر كلمة سر الحساب فوراً، واقطع جلسته، وبلّغ فريق الأمن عشان يشوفون وش سوّى بعد ما دخل.',
      };
    case 'password_spraying':
      return {
        title: 'تجربة كلمة سر وحدة على حسابات كثيرة',
        what: `جهاز عنوانه ${nm(a.source)} جرّب يدخل على ${counted(a.users.length, 'حساب', 'حسابات')} مختلفة خلال ${duration}: ${nameList(a.users)}.`,
        scary: 'نعم. هذي حيلة معروفة: المهاجم يجرّب كلمة سر شائعة على حسابات كثيرة، ويمشي ببطء عشان ما ينقفل أي حساب ولا أحد ينتبه.',
        todo: 'امنع هذا العنوان، وتأكد إن كل الحسابات المستهدفة كلمات سرها قوية ومفعّل لها التحقق بخطوتين.',
      };
    case 'off_hours_logon': {
      const logon = eventsById.get(a.event_ids[0]);
      const how = logon && LOGON_HOW[logon.logon_type] ? ` ${LOGON_HOW[logon.logon_type]}` : '';
      return {
        title: 'دخول في وقت غريب',
        what: `الحساب ${u} دخل على الجهاز الساعة ${nm(clock(a.time))} بعد نص الليل${how}${a.source !== 'local' ? `، ${fromText(a.source)}` : ''}.`,
        scary: 'مو بالضرورة. ممكن يكون موظف يشتغل متأخر. بس المخترقين يحبون يشتغلون بالليل لأن ما أحد يراقب.',
        todo: `اسأل صاحب الحساب ${u}: هل كنت أنت؟ وإذا لا، غيّر كلمة السر فوراً.`,
      };
    }
    case 'admin_group_add':
      return {
        title: 'حساب صار مدير',
        what: `${actor} أعطى الحساب ${u} صلاحيات مدير الجهاز.`,
        scary: ADMIN_SCARY,
        todo: ADMIN_TODO,
      };
    case 'new_admin_account':
      return {
        title: 'حساب جديد انسوّى وصار مدير بسرعة',
        what: `${actor} سوّى حساب جديد اسمه ${u}، وبعد ${duration} بس أعطاه صلاحيات مدير الجهاز.`,
        scary: 'نعم، وبقوة. هذي طريقة معروفة يترك فيها المخترق باب خلفي يرجع منه للجهاز، حتى لو انكشف حسابه الأول.',
        todo: `عطّل الحساب ${u} فوراً، وبلّغ فريق الأمن، وراجع وش سوّى الحساب ${actor}.`,
      };
    case 'log_cleared':
      return {
        title: 'أحد مسح سجل الأمان',
        what: `${u} مسح سجل الأمان في الجهاز. هذا السجل مثل كاميرا المراقبة: يسجّل مين دخل ووش سوّى.`,
        scary: CLEAR_SCARY,
        todo: CLEAR_TODO,
      };
    default:
      return { title: a.title, what: esc(a.title), scary: '', todo: '' };
  }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
const mitreLinks = (techniques) => techniques
  .map((t) => `<a href="${esc(t.url)}" target="_blank" rel="noopener"><bdi>${esc(t.id)}</bdi></a> <bdi class="muted">${esc(t.name)}</bdi>`)
  .join('<br>');

function techTable(rows) {
  const body = rows
    .filter(([, value, always]) => always || (value !== '' && value !== undefined && value !== null))
    .map(([label, value]) => `<tr><th scope="row">${label}</th><td>${value === '' ? '—' : value}</td></tr>`)
    .join('');
  return `<table>${body}</table>`;
}

const plain = (value) => (value ? `<bdi>${esc(value)}</bdi>` : '');

function card({ id, status, badges, time, text, extra = '', tech }) {
  return `
  <article class="card ${status}" id="${id}">
    <div class="card-head">
      <span class="badge ${status}">${STATUS[status].icon} ${STATUS[status].label}</span>
      ${badges}
      <time datetime="${esc(time)}"><bdi>${dateOf(time)} · ${clock(time)}</bdi></time>
    </div>
    <h3>${esc(text.title)}</h3>
    <dl class="qa">
      <div><dt>وش صار؟</dt><dd>${text.what}</dd></div>
      <div><dt>هل هذا يخوّف؟</dt><dd>${text.scary}</dd></div>
      <div><dt>وش المفروض أسوي؟</dt><dd>${text.todo}</dd></div>
    </dl>
    ${extra}
    <details class="tech">
      <summary>التفاصيل التقنية</summary>
      ${techTable(tech)}
    </details>
  </article>`;
}

function eventCard(e) {
  const text = explainEvent(e);
  const linked = e.alert_ids.map((id) => alertsById.get(id)).filter(Boolean);
  let extra = '';
  if (linked.length) {
    // On its own the event may look harmless - point to the bigger picture instead
    const titles = linked.map((a) => `«${esc(explainAlert(a).title)}»`).join(' و ');
    text.scary = `هذا الحدث جزء من تنبيه ${titles}، فلا تحكم عليه لوحده.`;
    text.todo = 'افتح التنبيه المرتبط وتابع خطواته.';
    extra = `<p class="linked">🔗 جزء من تنبيه: ${linked
      .map((a) => `<a href="#alert-${a.id}" data-jump="alert-${a.id}">${esc(explainAlert(a).title)}</a>`)
      .join('، ')}</p>`;
  }
  const techniques = [...new Map(linked.flatMap((a) => a.mitre).map((t) => [t.id, t])).values()];

  return card({
    id: `event-${e.id}`,
    status: e.status,
    badges: `<span class="badge type-badge">حدث <bdi>${e.event_id}</bdi></span>`,
    time: e.time,
    text,
    extra,
    tech: [
      ['رقم الحدث', `<bdi>${e.event_id} · ${esc(e.name)}</bdi>`, true],
      ['تقنية MITRE', techniques.length ? mitreLinks(techniques) : 'ما فيه (حدث بدون تنبيه)', true],
      ['الوقت', `<bdi>${fullTime(e.time)}</bdi>`, true],
      ['المصدر', e.source === 'local' ? 'نفس الجهاز (<bdi>local</bdi>)' : plain(e.source), true],
      ['الحساب', plain(e.user)],
      ['نفّذه', plain(e.actor)],
      ['الجهاز', e.workstation && e.workstation !== '-' ? plain(e.workstation) : ''],
      ['نوع الدخول', e.logon_type ? plain(`${e.logon_type} · ${e.logon_type_name}`) : ''],
      ['سبب الفشل', e.failure_reason ? plain(`${e.failure_reason} (${e.failure_code})`) : ''],
      ['المجموعة', plain(e.group)],
      ['الخادم الهدف', plain(e.target_server)],
    ],
  });
}

function alertCard(a) {
  const related = a.event_ids
    .map((id) => eventsById.get(id))
    .filter(Boolean)
    .map((e) => `<a href="#event-${e.id}" data-jump="event-${e.id}"><bdi>#${e.id} (${e.event_id})</bdi></a>`)
    .join(' ');

  return card({
    id: `alert-${a.id}`,
    status: a.status,
    badges: `<span class="badge alert-badge">تنبيه</span>
             <span class="badge type-badge"><bdi>${a.mitre.map((t) => esc(t.id)).join(' + ')}</bdi></span>`,
    time: a.time,
    text: explainAlert(a),
    tech: [
      ['نوع التنبيه', plain(`${a.kind} · ${a.severity}`), true],
      ['تقنية MITRE', mitreLinks(a.mitre), true],
      ['الوقت', a.time === a.time_end
        ? `<bdi>${fullTime(a.time)}</bdi>`
        : `<bdi>${fullTime(a.time)}</bdi><br>إلى <bdi>${fullTime(a.time_end)}</bdi>`, true],
      ['المصدر', !a.source ? '' : a.source === 'local' ? 'نفس الجهاز (<bdi>local</bdi>)' : plain(a.source), true],
      ['الحسابات', plain(a.users.join(', '))],
      ['نفّذه', plain(a.actor)],
      ['الأحداث المرتبطة', related],
      ['ملخص البرنامج', a.details.map((d) => `<bdi>${esc(d)}</bdi>`).join('<br>')],
    ],
  });
}

function section(title, hint, cards) {
  if (!cards.length) return '';
  return `
    <h2 class="section-title">${title} <span class="count">${cards.length}</span></h2>
    <p class="section-hint">${hint}</p>
    <div class="cards-grid">${cards.join('')}</div>`;
}

function render() {
  const matchStatus = (item) => state.status === 'all' || item.status === state.status;

  const alerts = ['all', 'alerts'].includes(state.type)
    ? DATA.alerts
      .filter(matchStatus)
      .sort((x, y) => SEVERITY_ORDER.indexOf(x.status) - SEVERITY_ORDER.indexOf(y.status)
        || x.time.localeCompare(y.time))
    : [];

  const events = state.type === 'alerts'
    ? []
    : DATA.events.filter((e) => matchStatus(e)
      && (['all', 'events'].includes(state.type) || String(e.event_id) === state.type));

  const html = section('التنبيهات', 'أنماط مريبة اكتشفها البرنامج لما ربط عدة أحداث ببعض.', alerts.map(alertCard))
    + section('الأحداث', 'كل حدث سجّله الجهاز، من الأقدم للأحدث.', events.map(eventCard));

  $('#cards').innerHTML = html || '<p class="empty">ما فيه بطاقات تطابق الفلتر.</p>';
  const total = DATA.events.length + DATA.alerts.length;
  $('#resultCount').textContent = `يعرض ${alerts.length + events.length} من ${total} بطاقة`;

  document.querySelectorAll('#statusFilter .chip').forEach((chip) => {
    chip.setAttribute('aria-pressed', String(chip.dataset.status === state.status));
  });
  $('#typeFilter').value = state.type;
}

function statusCounts() {
  const counts = Object.fromEntries(TILE_ORDER.map((s) => [s, { events: 0, alerts: 0 }]));
  DATA.events.forEach((e) => { counts[e.status].events += 1; });
  DATA.alerts.forEach((a) => { counts[a.status].alerts += 1; });
  return counts;
}

function renderSummary() {
  const counts = statusCounts();
  $('#tiles').innerHTML = TILE_ORDER.map((s) => `
    <button type="button" class="tile ${s}" data-status="${s}" title="اعرض البطاقات: ${STATUS[s].label}">
      <span class="icon">${STATUS[s].icon}</span>
      <span class="num">${counts[s].events + counts[s].alerts}</span>
      <span class="lbl">${STATUS[s].label}</span>
      <span class="sub">${counts[s].alerts} تنبيه · ${counts[s].events} حدث</span>
    </button>`).join('');

  const { start, end } = DATA.period;
  if (start) {
    const sameDay = dateOf(start) === dateOf(end);
    $('#period').innerHTML = `الفترة: <bdi>${dateOf(start)}</bdi> من الساعة <bdi>${clock(start)}</bdi> إلى `
      + `${sameDay ? '' : `<bdi>${dateOf(end)}</bdi> `}<bdi>${clock(end)}</bdi>`
      + ` · التوقيت <bdi>UTC${start.slice(19)}</bdi>`
      + ` · ${DATA.summary.events} حدث و${DATA.summary.alerts} تنبيهات`;
  }
}

function renderChart() {
  const box = $('.chart-box');
  if (typeof Chart === 'undefined') {
    box.innerHTML = '<p class="muted">ما قدرت أحمّل الرسم البياني (تحتاج إنترنت).</p>';
    return;
  }
  const counts = statusCounts();
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  new Chart($('#statusChart'), {
    type: 'doughnut',
    data: {
      labels: TILE_ORDER.map((s) => STATUS[s].label),
      datasets: [{
        data: TILE_ORDER.map((s) => counts[s].events + counts[s].alerts),
        backgroundColor: TILE_ORDER.map((s) => STATUS[s].color),
        borderColor: '#ffffff',
        borderWidth: 2,
      }],
    },
    options: {
      animation: false,
      maintainAspectRatio: false,
      cutout: '62%',
      plugins: {
        legend: { position: 'bottom', rtl: true, labels: { usePointStyle: true, padding: 14 } },
        tooltip: { rtl: true },
      },
    },
  });
}

function buildTypeFilter() {
  const ids = [...new Set(DATA.events.map((e) => e.event_id))].sort((x, y) => x - y);
  $('#typeFilter').innerHTML = `
    <option value="all">الكل</option>
    <option value="alerts">التنبيهات فقط</option>
    <option value="events">كل الأحداث</option>
    <optgroup label="حسب نوع الحدث">
      ${ids.map((id) => `<option value="${id}">${EVENT_NAMES[id] ?? id} (${id})</option>`).join('')}
    </optgroup>`;
}

function bindFilters() {
  document.addEventListener('click', (event) => {
    const statusButton = event.target.closest('[data-status]');
    if (statusButton) {
      state.status = statusButton.dataset.status;
      render();
      if (statusButton.classList.contains('tile')) $('.filters').scrollIntoView({ behavior: 'smooth' });
      return;
    }

    // Links between alerts and their events: clear the filters if the target is hidden
    const jump = event.target.closest('[data-jump]');
    if (jump) {
      event.preventDefault();
      if (!document.getElementById(jump.dataset.jump)) {
        state.status = 'all';
        state.type = 'all';
        render();
      }
      const target = document.getElementById(jump.dataset.jump);
      target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      target.classList.remove('flash');
      void target.offsetWidth; // restart the highlight animation
      target.classList.add('flash');
    }
  });

  $('#typeFilter').addEventListener('change', (event) => {
    state.type = event.target.value;
    render();
  });
}

function showError() {
  const box = $('#error');
  box.hidden = false;
  box.innerHTML = 'ما قدرت أقرأ ملف البيانات.<br>'
    + 'إذا فتحت الصفحة من جهازك مباشرة، شغّل سيرفر محلي من مجلد <bdi>login-analyzer</bdi>:<br>'
    + '<code>python serve_dashboard.py</code><br>'
    + 'وبعدها افتح <code>http://localhost:8000/dashboard/</code>';
}

async function init() {
  try {
    const response = await fetch(DATA_URL, { cache: 'no-store' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    DATA = await response.json();
  } catch (err) {
    showError();
    return;
  }
  DATA.alerts.forEach((a) => alertsById.set(a.id, a));
  DATA.events.forEach((e) => eventsById.set(e.id, e));

  renderSummary();
  renderChart();
  buildTypeFilter();
  bindFilters();
  render();
}

document.addEventListener('DOMContentLoaded', init);
