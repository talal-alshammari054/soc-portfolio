'use strict';

// The dashboard only ever reads the demo results produced by:
//   python process_analyzer.py --sample --export-json
const DATA_URL = 'data/sample_results.json';

const STATUS = {
  critical: { label: 'خطير', icon: '🔴', color: '#d64545' },
  attention: { label: 'يحتاج انتباه', icon: '🟡', color: '#e0a526' },
  normal: { label: 'طبيعي', icon: '🟢', color: '#2f9e64' },
};
const SEVERITY_ORDER = ['critical', 'attention', 'normal'];
const TILE_ORDER = ['normal', 'attention', 'critical'];

// Alert kinds (as written by process_analyzer.py) in plain Arabic, for the filter
const ALERT_KINDS = {
  encoded_powershell: 'أمر PowerShell مشفّر',
  powershell_download: 'PowerShell يحمّل من الإنترنت',
  suspicious_path: 'برنامج من مجلد مشبوه',
  office_child_process: 'أوفيس يشغّل أداة أوامر',
  lolbin: 'أداة ويندوز مستغلّة',
  recon_burst: 'أوامر استطلاع ورا بعض',
  shadow_copy_delete: 'حذف النسخ الاحتياطية',
  new_admin_account: 'حساب جديد صار مدير',
  admin_group_add: 'حساب صار مدير',
  account_created: 'حساب جديد من سطر الأوامر',
};
const LOG_NAMES = { Security: 'سجل الأمان (4688)', Sysmon: 'Sysmon (1)' };

const OFFICE_NAMES = {
  'winword.exe': 'وورد', 'excel.exe': 'إكسل', 'powerpnt.exe': 'باوربوينت',
  'outlook.exe': 'أوتلوك', 'msaccess.exe': 'أكسس', 'mspub.exe': 'ببلشر', 'onenote.exe': 'ون نوت',
};
const FOLDER_NAMES = {
  downloads: 'التنزيلات (Downloads)',
  public: 'العام (Public)',
  temp: 'الملفات المؤقتة (Temp)',
  appdata: 'بيانات التطبيقات (AppData)',
};

// What a plain discovery program tells the attacker
const DISCOVERY_EXPLAIN = {
  'whoami.exe': 'يسأل الجهاز: مين الحساب اللي أشتغل فيه، وش صلاحياته؟',
  'ipconfig.exe': 'يعرض إعدادات شبكة الجهاز (عنوانه وعنوان الراوتر).',
  'systeminfo.exe': 'يعرض معلومات الجهاز: النظام والتحديثات والمواصفات.',
  'hostname.exe': 'يعرض اسم الجهاز.',
  'tasklist.exe': 'يعرض البرامج الشغّالة الحين.',
  'netstat.exe': 'يعرض الاتصالات الشبكية المفتوحة.',
  'arp.exe': 'يعرض الأجهزة اللي يعرفها الجهاز في الشبكة.',
  'route.exe': 'يعرض مسارات الشبكة.',
  'nltest.exe': 'يفحص علاقة الجهاز بالدومين (نطاق الشركة).',
  'quser.exe': 'يعرض مين مسجّل دخول على الجهاز.',
};

const ADMIN_SCARY = 'نعم، انتبه. المدير يقدر يسوي أي شي في الجهاز: يثبّت برامج، ويقرأ كل الملفات، ويطفي الحماية. وهذي من أول الأشياء اللي يسويها المخترق.';
const ADMIN_TODO = 'تأكد فوراً إن هذي الإضافة مطلوبة. وإذا ما أحد يعرف عنها، شيل الصلاحية وبلّغ فريق الأمن.';

const state = { status: 'all', type: 'all' };
let DATA = null;
const alertsById = new Map();
const eventsById = new Map();

const $ = (selector) => document.querySelector(selector);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
// Command lines come from the log and can contain anything: always escape them
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Names, IPs and other Latin text are isolated so they don't break the RTL line
const nm = (value) => `<bdi class="name">${esc(value)}</bdi>`;
const nameList = (values) => values.map(nm).join('، ');
const cmdBlock = (value) => `<code class="cmd">${esc(value)}</code>`;

const lower = (value) => String(value ?? '').toLowerCase();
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

// The text that matters most: what the command really does (decoded if it was hidden)
const realCommand = (e) => e.decoded_command || e.command_line;
const viaParent = (e) => (e.parent_name ? ` عن طريق ${nm(e.parent_name)}` : '');
const fromHost = (a) => (a.source ? ` من العنوان ${nm(a.source)}` : '');

function folderOf(path) {
  const p = lower(path);
  if (p.includes('\\downloads\\')) return FOLDER_NAMES.downloads;
  if (p.includes('\\users\\public\\')) return FOLDER_NAMES.public;
  if (p.includes('\\temp\\')) return FOLDER_NAMES.temp;
  return FOLDER_NAMES.appdata;
}

// ---------------------------------------------------------------------------
// Plain-language explanations: what happened / is it scary / what to do
// ---------------------------------------------------------------------------
const unquote = (value) => String(value ?? '').replace(/"/g, '');

// "net.exe" does many different things - read the command to know which one
function explainNet(e) {
  const c = e.command_line;
  const u = nm(e.user);

  const group = c.match(/\bnet1?(?:\.exe)?"?\s+localgroup\s+("[^"]+"|\S+)\s+("[^"]+"|\S+)\s+\/add/i);
  if (group) {
    const groupName = unquote(group[1]);
    if (lower(groupName) === 'administrators') {
      return {
        title: 'إضافة مستخدم للمدراء',
        what: `${u} أعطى الحساب ${nm(unquote(group[2]))} صلاحيات مدير الجهاز: ${cmdBlock(c)}`,
        scary: ADMIN_SCARY,
        todo: ADMIN_TODO,
      };
    }
    return {
      title: 'إضافة مستخدم لمجموعة',
      what: `${u} أضاف الحساب ${nm(unquote(group[2]))} لمجموعة ${nm(groupName)}.`,
      scary: 'يعتمد على المجموعة. بعض المجموعات تعطي صلاحيات زيادة.',
      todo: 'تأكد إن الإضافة مطلوبة.',
    };
  }

  const user = c.match(/\bnet1?(?:\.exe)?"?\s+user\s+("[^"]+"|[^\s/]+)/i);
  const target = user ? nm(unquote(user[1])) : 'حساب';
  if (user && /\/add\b/i.test(c)) {
    return {
      title: 'إنشاء حساب جديد',
      what: `${u} سوّى حساب جديد اسمه ${target}.`,
      scary: 'يعتمد. إنشاء الحسابات شغل طبيعي لقسم التقنية، لكن المخترق بعد يسوي لنفسه حساب عشان يرجع للجهاز متى ما بغى.',
      todo: 'تأكد إن فيه طلب رسمي لهذا الحساب، وإن اللي سوّاه مسموح له.',
    };
  }
  if (user && /\/active:no/i.test(c)) {
    return {
      title: 'تعطيل حساب',
      what: `${u} عطّل الحساب ${target}، فما عاد أحد يقدر يدخل فيه.`,
      scary: 'غالباً لا. يصير لما موظف يترك الشغل. لكن لو تعطّل حساب مهم فجأة، ممكن أحد يحاول يعطّل الشغل.',
      todo: 'تأكد إن التعطيل مقصود.',
    };
  }
  if (user && /\/active:yes/i.test(c)) {
    return {
      title: 'تفعيل حساب',
      what: `${u} فعّل الحساب ${target}، فصار يقدر يُستخدم للدخول.`,
      scary: 'غالباً عادي. لكن لو حساب قديم ومقفول من زمان انفتح فجأة، لازم ينسأل عنه.',
      todo: 'تأكد إن تفعيل الحساب كان مطلوب.',
    };
  }
  if (user && /\/(delete|del)\b/i.test(c)) {
    return {
      title: 'حذف حساب',
      what: `${u} حذف الحساب ${target} نهائياً.`,
      scary: 'غالباً تنظيف عادي للحسابات القديمة. لكن المخترق ممكن يحذف حساب سوّاه عشان يخفي أثره.',
      todo: 'تأكد إن الحذف كان مطلوب، وإن الحساب ما كان له استخدام مشبوه قبل.',
    };
  }
  return {
    title: 'استعلام عن الحسابات',
    what: `${u} سأل الجهاز عن الحسابات أو المجموعات فيه: ${cmdBlock(c)}`,
    scary: 'لا لوحده. هذا أمر عادي لقسم التقنية. المشكلة لو جاء ورا أوامر استطلاع كثيرة بسرعة، وهذا يكشفه التنبيه المخصص.',
    todo: 'ما تحتاج تسوي شي.',
  };
}

function explainEvent(e) {
  const u = nm(e.user);
  const p = nm(e.process_name);
  const exe = lower(e.process_name);

  switch (exe) {
    case 'explorer.exe':
      return {
        title: 'بداية جلسة المستخدم',
        what: `سطح المكتب اشتغل للحساب ${u}، يعني دخل على جهازه وبدأ يستخدمه.`,
        scary: 'لا. هذا أول شي يشتغل لما أي شخص يدخل.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 'cmd.exe':
      return {
        title: 'فتح نافذة الأوامر',
        what: `${u} فتح نافذة الأوامر السوداء (cmd)${viaParent(e)}.`,
        scary: 'غالباً لا. قسم التقنية يستخدمها. لكن المخترق بعد يشغّل أوامره منها، فانتبه لو فتحها حساب ما يحتاجها أو في وقت غريب.',
        todo: 'شوف الأوامر اللي اشتغلت بعدها وتأكد إنها عادية.',
      };
    case 'net.exe':
    case 'net1.exe':
      return explainNet(e);
    case 'powershell.exe':
    case 'pwsh.exe':
      return {
        title: 'تشغيل PowerShell',
        what: `${u} شغّل PowerShell بهذا الأمر: ${cmdBlock(e.command_line)}`,
        scary: 'غالباً لا. مدراء النظام يستخدمونه كثير لإدارة الجهاز. الخطر لو الأمر مشفّر أو يحمّل من الإنترنت، وهذا الأمر ما فيه شي من هذا.',
        todo: 'تأكد بس إن الأمر من شغل قسم التقنية.',
      };
    case 'chrome.exe':
    case 'msedge.exe':
    case 'firefox.exe':
      return {
        title: 'فتح المتصفح',
        what: `${u} فتح المتصفح ${p}.`,
        scary: 'لا. متصفح معروف ومستخدم كل يوم.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 'onedrive.exe':
      return {
        title: 'تشغيل OneDrive',
        what: `برنامج الملفات السحابية ${p} اشتغل للحساب ${u}.`,
        scary: 'لا. هذا برنامج مايكروسوفت المعروف، ومسموح له يشتغل من مجلد المستخدم.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 'winword.exe':
    case 'excel.exe':
    case 'powerpnt.exe':
    case 'outlook.exe':
      return {
        title: `فتح ${OFFICE_NAMES[exe]}`,
        what: `${u} فتح برنامج ${OFFICE_NAMES[exe]}${e.command_line ? ` بهذا الأمر: ${cmdBlock(e.command_line)}` : '.'}`,
        scary: 'لا لوحده. فتح ملف أوفيس شغل يومي. الخطر لو الملف طلع منه برنامج ثاني، وهذا يكشفه تنبيه مخصص.',
        todo: 'ما تحتاج تسوي شي، إلا لو ظهر تنبيه مرتبط.',
      };
    case 'splwow64.exe':
      return {
        title: 'خدمة الطباعة',
        what: `ويندوز شغّل خدمة الطباعة لما ${u} طلب طباعة من ${e.parent_name ? nm(e.parent_name) : 'برنامج'}.`,
        scary: 'لا. هذا جزء من ويندوز.',
        todo: 'ما تحتاج تسوي شي.',
      };
    case 'rundll32.exe':
      return {
        title: 'تشغيل ملف DLL عن طريق ويندوز',
        what: `${u} شغّل ${p}، أداة ويندوز تشغّل ملفات DLL (مكوّنات برمجية)، مثل ما تفتح لوحة التحكم: ${cmdBlock(e.command_line)}`,
        scary: 'غالباً لا. ما لقينا في الأمر عنوان إنترنت ولا ملف من مجلد مستخدم، وهذا الاستخدام العادي.',
        todo: 'ما تحتاج تسوي شي.',
      };
    default:
      if (DISCOVERY_EXPLAIN[exe]) {
        return {
          title: 'سؤال الجهاز عن نفسه',
          what: `${u} شغّل ${p}. ${DISCOVERY_EXPLAIN[exe]}`,
          scary: 'لا لوحده. أمر عادي لقسم التقنية. المشكلة لو جاء ورا أوامر استطلاع كثيرة بسرعة، وهذا يكشفه التنبيه المخصص.',
          todo: 'ما تحتاج تسوي شي.',
        };
      }
      return {
        title: `تشغيل ${e.process_name}`,
        what: `${u} شغّل البرنامج ${p}${viaParent(e)}: ${cmdBlock(e.command_line)}`,
        scary: 'ما لقى البرنامج أي نمط مريب. لكن لو ما تعرف البرنامج، اسأل عنه.',
        todo: 'إذا كان البرنامج مألوف ما تحتاج شي.',
      };
  }
}

const COMMON_DOWNLOAD_TODO = 'افصل الجهاز عن الشبكة (بدون ما تطفيه)، وامنع العنوان، وراجع الملفات اللي نزلت، وبلّغ فريق الأمن.';

function explainLolbin(a, e) {
  const u = nm(a.users[0] ?? '');
  const exe = lower(e?.process_name);
  const where = fromHost(a);
  const base = 'ويندوز يثق في هذي الأداة لأنها منه، وكثير من برامج الحماية ما تراقبها، ولهذا المخترقين يحبون يستغلونها.';

  switch (exe) {
    case 'certutil.exe':
      return {
        title: 'أداة ويندوز تنزّل ملف من الإنترنت',
        what: `${u} استخدم الأداة ${nm('certutil')} (أداة الشهادات من ويندوز) عشان ينزّل ملف${where}: ${cmdBlock(e.command_line)}`,
        scary: `نعم. هذي الأداة مو مصمّمة للتنزيل. ${base}`,
        todo: `احذف الملف اللي نزل بعد ما تحتفظ بنسخة للتحليل، وشوف وش اشتغل بعده. ${COMMON_DOWNLOAD_TODO}`,
      };
    case 'mshta.exe':
      return {
        title: 'تشغيل سكربت من الإنترنت عن طريق mshta',
        what: `${u} شغّل الأداة ${nm('mshta')} عشان تفتح وتشغّل صفحة سكربت من${a.source ? ` ${nm(a.source)}` : ' خارج الجهاز'}: ${cmdBlock(e.command_line)}`,
        scary: `نعم. ${base} وما فيه سبب عادي يخلي أحد يشغّل سكربت من الإنترنت بهالطريقة.`,
        todo: `${COMMON_DOWNLOAD_TODO}`,
      };
    case 'rundll32.exe':
      return {
        title: 'تحميل ملف مشبوه عن طريق rundll32',
        what: `${u} شغّل الأداة ${nm('rundll32')} عشان تحمّل ملف DLL من مجلد يقدر أي مستخدم يكتب فيه: ${cmdBlock(e.command_line)}`,
        scary: `نعم. ملفات النظام الحقيقية تكون في مجلد ويندوز، مو في مجلد المستخدم. ${base}`,
        todo: 'احتفظ بنسخة من الملف للتحليل، واعزل الجهاز، وشوف مين حط الملف هناك وكيف.',
      };
    case 'regsvr32.exe':
      return {
        title: 'تشغيل سكربت بعيد عن طريق regsvr32',
        what: `${u} شغّل الأداة ${nm('regsvr32')} عشان تحمّل سكربت من${a.source ? ` ${nm(a.source)}` : ' خارج الجهاز'} وتشغّله: ${cmdBlock(e.command_line)}`,
        scary: `نعم. هذي حيلة معروفة اسمها Squiblydoo. ${base}`,
        todo: `${COMMON_DOWNLOAD_TODO}`,
      };
    default:
      return {
        title: 'استخدام مريب لأداة ويندوز',
        what: `${u} استخدم أداة من ويندوز بطريقة مريبة: ${cmdBlock(e?.command_line)}`,
        scary: `نعم. ${base}`,
        todo: 'راجع الأمر، وإذا ما تعرف مصدره بلّغ فريق الأمن.',
      };
  }
}

function explainAlert(a) {
  const u = nm(a.users[0] ?? '');
  const e = eventsById.get(a.event_ids[0]);
  const duration = durationText(a.duration_seconds);

  switch (a.kind) {
    case 'encoded_powershell':
      return {
        title: 'أمر PowerShell مشفّر',
        what: `${u} شغّل PowerShell بأمر مشفّر، يعني مكتوب بشكل ما يقدر إنسان يقرأه. بعد فك التشفير طلع إنه: ${cmdBlock(e?.decoded_command)}`,
        scary: 'نعم. التشفير غرضه إخفاء وش يسوي الأمر. الشغل العادي نادراً يحتاجه، والمخترقين يسوونه كثير عشان ما أحد يقرأ أوامرهم.',
        todo: 'اقرأ الأمر بعد فكه، وإذا ما تعرف مصدره بلّغ فريق الأمن، وراجع وش اشتغل بعده.',
      };
    case 'powershell_download':
      return {
        title: 'PowerShell يحمّل من الإنترنت',
        what: `${u} شغّل PowerShell وطلب منه يحمّل ملف أو سكربت من الإنترنت${fromHost(a)}: ${cmdBlock(e ? realCommand(e) : '')}`,
        scary: 'نعم. هذا أسلوب معروف: المهاجم يدخل بشي صغير، وبعدين يجيب أدواته الباقية من الإنترنت بالخفاء.',
        todo: COMMON_DOWNLOAD_TODO,
      };
    case 'suspicious_path': {
      const folder = e ? folderOf(e.process) : '';
      return {
        title: 'برنامج اشتغل من مجلد مشبوه',
        what: `${u} شغّل البرنامج ${nm(e?.process_name)} من مجلد ${folder}، وهذا مجلد يقدر أي مستخدم يحط فيه ملفات.`,
        scary: 'يعتمد. البرامج المثبّتة بشكل صحيح تكون في Program Files، مو في هالمجلدات. ممكن يكون مثبّت برنامج نزّله الموظف بنفسه، وممكن يكون برنامج خبيث نزل في الخفاء.',
        todo: `اسأل ${u}: هل نزّلت هذا البرنامج بنفسك؟ وإذا لا، لا تتركه يشتغل، وافحص الملف، وبلّغ فريق الأمن.`,
      };
    }
    case 'office_child_process': {
      const app = OFFICE_NAMES[lower(e?.parent_name)] ?? 'أوفيس';
      return {
        title: 'برنامج أوفيس شغّل أداة أوامر',
        what: `برنامج ${app} فتح ${nm(e?.process_name)} بشكل خفي للحساب ${u}. ملف أوفيس عادي ما يسوي كذا.${e?.parent_command_line ? ` الملف المفتوح: ${cmdBlock(e.parent_command_line)}` : ''}`,
        scary: 'نعم، وبقوة. هذا شكل ملف مرفق خبيث (ماكرو): الموظف يفتح الملف، والملف يشغّل أوامر ورا ظهره.',
        todo: `افصل الجهاز عن الشبكة، ولا تفتح الملف مرة ثانية، وأرسله لفريق الأمن، وغيّر كلمة سر ${u}.`,
      };
    }
    case 'lolbin':
      return explainLolbin(a, e);
    case 'recon_burst': {
      const commands = a.event_ids
        .map((id) => eventsById.get(id))
        .filter(Boolean)
        .map((ev) => cmdBlock(ev.command_line))
        .join('');
      return {
        title: 'أوامر استطلاع ورا بعض',
        what: `${u} شغّل ${counted(a.count, 'أمر', 'أوامر')} تسأل الجهاز عن نفسه خلال ${duration} بس:${commands}`,
        scary: 'يعتمد. كل أمر لوحده عادي، لكن أوامر كثيرة ورا بعض بهالسرعة معناها غالباً أحد يتعرّف على الجهاز: مين أنا؟ مين المدراء؟ وش الشبكة؟ هذا أول شي يسويه المهاجم بعد ما يدخل.',
        todo: `اسأل ${u}: هل كنت أنت؟ وإذا لا، غيّر كلمة السر، وراجع تسجيلات الدخول في نفس الوقت (login-analyzer)، وشوف وش اشتغل بعدها.`,
      };
    }
    case 'new_admin_account':
      return {
        title: 'حساب جديد انسوّى وصار مدير بسرعة',
        what: `${nm(a.actor)} سوّى حساب جديد اسمه ${u} من سطر الأوامر، وبعد ${duration} بس أعطاه صلاحيات مدير الجهاز.`,
        scary: 'نعم، وبقوة. هذي طريقة معروفة يترك فيها المخترق باب خلفي يرجع منه للجهاز، حتى لو انكشف حسابه الأول.',
        todo: `عطّل الحساب ${u} فوراً، وبلّغ فريق الأمن، وراجع وش سوّى الحساب ${nm(a.actor)}. وطابق الوقت مع تسجيلات الدخول (login-analyzer).`,
      };
    case 'admin_group_add':
      return {
        title: 'حساب صار مدير',
        what: `${nm(a.actor)} أعطى الحساب ${u} صلاحيات مدير الجهاز عن طريق سطر الأوامر: ${cmdBlock(e?.command_line)}`,
        scary: ADMIN_SCARY,
        todo: ADMIN_TODO,
      };
    case 'account_created':
      return {
        title: 'حساب جديد انسوّى من سطر الأوامر',
        what: `${nm(a.actor)} سوّى حساب جديد اسمه ${u} من سطر الأوامر: ${cmdBlock(e?.command_line)}`,
        scary: 'يعتمد. إنشاء الحسابات شغل طبيعي لقسم التقنية، لكن المخترق بعد يسوي لنفسه حساب عشان يرجع للجهاز متى ما بغى.',
        todo: 'تأكد إن فيه طلب رسمي لهذا الحساب، وإن اللي سوّاه مسموح له. وإذا انضاف بعدها للمدراء، يصير تنبيه خطير.',
      };
    case 'shadow_copy_delete':
      return {
        title: 'حذف النسخ الاحتياطية',
        what: `${u} شغّل أمر يحذف كل نسخ الاسترجاع (Shadow Copies) في الجهاز: ${cmdBlock(e?.command_line)}`,
        scary: 'نعم، وبقوة. هذي النسخ هي اللي ترجّع ملفاتك لو انحذفت. حذفها غالباً آخر خطوة قبل ما برنامج الفدية يشفّر ملفاتك ويطلب مبلغ.',
        todo: 'افصل الجهاز عن الشبكة فوراً ولا تطفيه، وبلّغ فريق الأمن، وتأكد إن عندك نسخة احتياطية خارج الجهاز.',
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
    badges: `<span class="badge type-badge">برنامج <bdi>${esc(e.process_name)}</bdi></span>`,
    time: e.time,
    text,
    extra,
    tech: [
      ['البرنامج', `<bdi>${esc(e.process)}</bdi>`, true],
      ['سطر الأوامر', e.command_line ? cmdBlock(e.command_line) : 'غير مسجّل (تسجيل سطر الأوامر مطفي)', true],
      ['بعد فك التشفير', e.decoded_command ? cmdBlock(e.decoded_command) : ''],
      ['البرنامج اللي شغّله', plain(e.parent)],
      ['أمر البرنامج اللي شغّله', e.parent_command_line ? cmdBlock(e.parent_command_line) : ''],
      ['تقنية MITRE', techniques.length ? mitreLinks(techniques) : 'ما فيه (حدث بدون تنبيه)', true],
      ['الوقت', `<bdi>${fullTime(e.time)}</bdi>`, true],
      ['الحساب', plain(e.domain ? `${e.domain}\\${e.user}` : e.user), true],
      ['مستوى الصلاحية', plain([e.integrity, e.elevation].filter(Boolean).join(' · '))],
      ['السجل', `<bdi>${esc(e.log)} · ${e.event_id}</bdi> ${LOG_NAMES[e.log] ? `<bdi class="muted">(${LOG_NAMES[e.log]})</bdi>` : ''}`, true],
      ['رقم العملية', plain(`PID ${e.pid} ← ${e.parent_pid}`)],
      ['البصمة', plain(e.hashes)],
    ],
  });
}

function alertCard(a) {
  const related = a.event_ids
    .map((id) => eventsById.get(id))
    .filter(Boolean)
    .map((e) => `<a href="#event-${e.id}" data-jump="event-${e.id}"><bdi>#${e.id} (${esc(e.process_name)})</bdi></a>`)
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
      ['الجهاز البعيد في الأمر', plain(a.source)],
      ['الحسابات', plain(a.users.join(', '))],
      ['العمليات المرتبطة', related],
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

// The type filter: alerts only / processes only / one alert kind / one log
function matchType(item, isAlert) {
  const t = state.type;
  if (t === 'all') return true;
  if (t === 'alerts') return isAlert;
  if (t === 'events') return !isAlert;
  if (t.startsWith('kind:')) {
    const kind = t.slice(5);
    if (isAlert) return item.kind === kind;
    // show the processes that caused alerts of this kind
    return item.alert_ids.some((id) => alertsById.get(id)?.kind === kind);
  }
  if (t.startsWith('log:')) return !isAlert && item.log === t.slice(4);
  return true;
}

function render() {
  const matchStatus = (item) => state.status === 'all' || item.status === state.status;

  const alerts = DATA.alerts
    .filter((a) => matchStatus(a) && matchType(a, true))
    .sort((x, y) => SEVERITY_ORDER.indexOf(x.status) - SEVERITY_ORDER.indexOf(y.status)
      || x.time.localeCompare(y.time));
  const events = DATA.events.filter((e) => matchStatus(e) && matchType(e, false));

  const html = section('التنبيهات', 'أنماط مريبة اكتشفها البرنامج من الأوامر اللي اشتغلت.', alerts.map(alertCard))
    + section('البرامج المشغّلة', 'كل برنامج اشتغل على الجهاز، من الأقدم للأحدث.', events.map(eventCard));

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
      <span class="sub">${counts[s].alerts} تنبيه · ${counts[s].events} برنامج</span>
    </button>`).join('');

  const { start, end } = DATA.period;
  if (start) {
    const sameDay = dateOf(start) === dateOf(end);
    $('#period').innerHTML = `الفترة: <bdi>${dateOf(start)}</bdi> من الساعة <bdi>${clock(start)}</bdi> إلى `
      + `${sameDay ? '' : `<bdi>${dateOf(end)}</bdi> `}<bdi>${clock(end)}</bdi>`
      + ` · التوقيت <bdi>UTC${start.slice(19)}</bdi>`
      + ` · ${counted(DATA.summary.events, 'برنامج', 'برامج')} و${counted(DATA.summary.alerts, 'تنبيه', 'تنبيهات')}`;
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
  const kinds = [...new Set(DATA.alerts.map((a) => a.kind))];
  const logs = [...new Set(DATA.events.map((e) => e.log))];
  $('#typeFilter').innerHTML = `
    <option value="all">الكل</option>
    <option value="alerts">التنبيهات فقط</option>
    <option value="events">كل البرامج المشغّلة</option>
    <optgroup label="حسب نوع التنبيه">
      ${kinds.map((k) => `<option value="kind:${esc(k)}">${esc(ALERT_KINDS[k] ?? k)}</option>`).join('')}
    </optgroup>
    <optgroup label="حسب السجل">
      ${logs.map((l) => `<option value="log:${esc(l)}">${esc(LOG_NAMES[l] ?? l)}</option>`).join('')}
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

    // Links between alerts and their processes: clear the filters if the target is hidden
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
    + 'إذا فتحت الصفحة من جهازك مباشرة، شغّل سيرفر محلي من مجلد <bdi>process-analyzer</bdi>:<br>'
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
