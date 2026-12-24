document.addEventListener('DOMContentLoaded', () => {
  const root = document.documentElement;
  const themeKey = window.AuthGuardTheme?.storageKey || 'authguard.theme.v1';
  let theme = root.dataset.theme === 'light' ? 'light' : 'dark';
  try {
    const savedTheme = localStorage.getItem(themeKey);
    if (savedTheme === 'light' || savedTheme === 'dark') theme = savedTheme;
  } catch (_) {}
  root.dataset.theme = theme;
  document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
    const updateThemeButton = () => {
      const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      button.textContent = next === 'light' ? '☀ Light mode' : '☾ Dark mode';
      button.setAttribute('aria-label', 'Switch to ' + next + ' mode');
      button.setAttribute('aria-pressed', String(root.dataset.theme === 'light'));
    };
    updateThemeButton();
    button.addEventListener('click', () => {
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(themeKey, root.dataset.theme); } catch (_) {}
      updateThemeButton();
    });
  });
  document.querySelectorAll('[data-delete-account-form]').forEach((form) => {
    form.addEventListener('submit', (event) => {
      if (!window.confirm('Delete your AuthGuard account permanently? This cannot be undone.')) event.preventDefault();
    });
  });

  document.querySelectorAll('input[type="password"]').forEach((field) => {
    if (field.dataset.eyeToggleReady === 'true') return;
    field.dataset.eyeToggleReady = 'true';
    const wrapper = document.createElement('span');
    wrapper.className = 'password-field';
    field.parentNode.insertBefore(wrapper, field);
    wrapper.appendChild(field);

    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'password-toggle';
    toggle.setAttribute('aria-label', 'Show password');
    toggle.setAttribute('aria-pressed', 'false');
    toggle.title = 'Show password';
    toggle.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path class="eye-outline" d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"></path><circle class="eye-pupil" cx="12" cy="12" r="3"></circle><path class="eye-slash" d="M3 3l18 18"></path></svg><span class="sr-only">Show password</span>';
    toggle.addEventListener('click', () => {
      const visible = field.type === 'password';
      field.type = visible ? 'text' : 'password';
      toggle.setAttribute('aria-pressed', String(visible));
      toggle.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
      toggle.title = visible ? 'Hide password' : 'Show password';
      toggle.querySelector('.sr-only').textContent = visible ? 'Hide password' : 'Show password';
    });
    wrapper.appendChild(toggle);
  });
});document.addEventListener('DOMContentLoaded', () => {
  const tabButtons = document.querySelectorAll('[data-dashboard-tab]');
  tabButtons.forEach((button) => {
    button.addEventListener('click', () => {
      const selected = button.dataset.dashboardTab;
      tabButtons.forEach((tab) => tab.setAttribute('aria-selected', String(tab === button)));
      document.querySelectorAll('[data-dashboard-panel]').forEach((panel) => {
        panel.hidden = panel.dataset.dashboardPanel !== selected;
      });
    });
  });
  const refresh = document.querySelector('.refresh-dashboard');
  if (refresh) refresh.addEventListener('click', () => window.location.reload());

  const emailForm = document.querySelector('[data-email-form]');
  const emailDraftKey = 'authguard.emailAnalyzerDraft.v1';
  document.querySelectorAll('form[action$="/logout"]').forEach((form) => {
    form.addEventListener('submit', () => {
      try { sessionStorage.removeItem(emailDraftKey); } catch (_) {}
    });
  });
  if (emailForm) {
    const fields = [...emailForm.querySelectorAll('input[name], textarea[name], select[name]')]
      .filter((field) => !['hidden', 'submit', 'button'].includes(field.type));
    const saveDraft = () => {
      const draft = {};
      fields.forEach((field) => {
        draft[field.name] = field.type === 'checkbox'
          ? { checked: field.checked }
          : { value: field.value };
      });
      try { sessionStorage.setItem(emailDraftKey, JSON.stringify(draft)); } catch (_) {}
    };
    try {
      const saved = JSON.parse(sessionStorage.getItem(emailDraftKey) || 'null');
      if (saved) fields.forEach((field) => {
        if (!Object.prototype.hasOwnProperty.call(saved, field.name)) return;
        if (field.type === 'checkbox') field.checked = Boolean(saved[field.name].checked);
        else field.value = saved[field.name].value ?? '';
      });
    } catch (_) {}
    emailForm.addEventListener('input', saveDraft);
    emailForm.addEventListener('change', saveDraft);
    window.addEventListener('pagehide', saveDraft);

    const clearDraft = emailForm.querySelector('[data-clear-email-draft]');
    if (clearDraft) clearDraft.addEventListener('click', () => {
      try { sessionStorage.removeItem(emailDraftKey); } catch (_) {}
      fields.forEach((field) => {
        if (field.type === 'checkbox') field.checked = false;
        else field.value = '';
      });
    });

    emailForm.addEventListener('submit', () => {
      const submit = emailForm.querySelector('[data-email-submit]');
      if (!submit) return;
      submit.disabled = true;
      submit.textContent = 'Analyzing…';
      emailForm.setAttribute('aria-busy', 'true');
    });
  }

  const resetForm = document.querySelector('[data-reset-form]');
  if (resetForm) {
    const tokenField = resetForm.querySelector('[data-reset-token]');
    const status = document.querySelector('[data-reset-status]');
    const fragmentToken = window.location.hash.slice(1);
    if (!tokenField.value && /^[A-Za-z0-9_-]{43}$/.test(fragmentToken)) {
      tokenField.value = fragmentToken;
      window.history.replaceState(null, document.title, window.location.pathname + window.location.search);
    }
    const hasToken = /^[A-Za-z0-9_-]{43}$/.test(tokenField.value);
    resetForm.hidden = !hasToken;
    if (status) {
      if (hasToken) status.hidden = true;
      else if (status.dataset.resetError === 'true') status.hidden = true;
      else {
        status.hidden = false;
        status.textContent = 'This reset link is missing or invalid. Request a new link to continue.';
      }
    }
  }

  const recoveryForm = document.querySelector('[data-recovery-verify-form]');
  if (recoveryForm) {
    const tokenField = recoveryForm.querySelector('[data-recovery-verify-token]');
    const status = document.querySelector('[data-recovery-verify-status]');
    const fragmentToken = window.location.hash.slice(1);
    if (!tokenField.value && /^[A-Za-z0-9_-]{43}$/.test(fragmentToken)) {
      tokenField.value = fragmentToken;
      window.history.replaceState(null, document.title, window.location.pathname + window.location.search);
    }
    const hasToken = /^[A-Za-z0-9_-]{43}$/.test(tokenField.value);
    recoveryForm.hidden = !hasToken;
    if (status) {
      status.hidden = hasToken || status.dataset.verifyError === 'true';
      if (!hasToken && status.dataset.verifyError !== 'true') {
        status.textContent = 'This verification link is missing or invalid. Request a new link from Account Settings.';
      }
    }
  }

  const simulationRoot = document.querySelector('[data-simulation-root]');
  if (simulationRoot) {
    const setup = simulationRoot.querySelector('[data-sim-setup]');
    const categorySelect = setup.querySelector('[data-sim-category]');
    const sqlScenarioLabel = setup.querySelector('[data-sim-sql-only]');
    const xssScenarioLabel = setup.querySelector('[data-sim-xss-only]');
    const csrfScenarioLabel = setup.querySelector('[data-sim-csrf-only]');
    const attackSelect = setup.querySelector('[data-sim-attack]');
    const targetSelect = setup.querySelector('[data-sim-target]');
    const attackHelp = setup.querySelector('[data-sim-attack-help]');
    const targetHelp = setup.querySelector('[data-sim-target-help]');
    const errorBox = setup.querySelector('[data-sim-error]');
    const live = simulationRoot.querySelector('[data-sim-live]');
    const runsHost = simulationRoot.querySelector('[data-sim-runs]');
    const liveStatus = simulationRoot.querySelector('[data-sim-live-status]');
    const liveTitle = simulationRoot.querySelector('[data-sim-live-title]');
    const setupTitle = simulationRoot.querySelector('[data-sim-setup-title]');
    const setupDescription = simulationRoot.querySelector('[data-sim-setup-description]');
    const defenseLabel = simulationRoot.querySelector('[data-sim-defense-label]');
    const safetyNote = simulationRoot.querySelector('[data-sim-safety-note]');
    const feedTitle = simulationRoot.querySelector('[data-sim-feed-title]');
    const feedCount = simulationRoot.querySelector('[data-sim-feed-count]');
    const feedList = simulationRoot.querySelector('[data-sim-feed-list]');
    const scenes = [...simulationRoot.querySelectorAll('[data-sim-scene]')];
    const categoryInfo = {
      password: {title:'Password Attacks', live:'Password Attack Engine', feed:'Password attack event feed', setup:'Choose an attack pattern and inspect synthetic login defenses.', defense:'Password Defense', note:'Fixed synthetic demo accounts and local password candidates only. No AuthGuard accounts or login endpoints are used.'},
      sql_injection: {title:'SQL Injection', live:'Database Query Sandbox', feed:'SQL query event feed', setup:'Trace a fixed test input through the toy query handler and synthetic records.', defense:'Query Protection', note:'Query logic runs against three fixed synthetic records. AuthGuard’s database is never queried and no SQL is executed.'},
      xss: {title:'Cross-Site Scripting (XSS)', live:'Browser Output Sandbox', feed:'XSS rendering event feed', setup:'Inspect an inert sample as it passes through a selected rendering context.', defense:'Output Encoding', note:'The browser scene uses text-only DOM output. Sample markup stays inert and no script executes.'},
      csrf: {title:'Cross-Site Request Forgery (CSRF)', live:'Request Validation Sandbox', feed:'CSRF request event feed', setup:'Trace a simulated request through token validation to an isolated demo action.', defense:'CSRF Validation', note:'Only an in-memory synthetic preference state changes. No AuthGuard session or account state is touched.'}
    };
    const defenseSelect=defenseLabel.querySelector('select');
    const defenseHelp=defenseLabel.querySelector('small');
    const stopButton = simulationRoot.querySelector('[data-sim-stop]');
    const pauseButton = simulationRoot.querySelector('[data-sim-pause]');
    const resumeButton = simulationRoot.querySelector('[data-sim-resume]');
    const nextStepButton = simulationRoot.querySelector('[data-sim-next-step]');
    const resetButton = simulationRoot.querySelector('[data-sim-reset]');
    const comparePanel = simulationRoot.querySelector('[data-sim-comparison]');
    const compareRows = simulationRoot.querySelector('[data-sim-comparison-rows]');
    const compareChart = simulationRoot.querySelector('[data-sim-comparison-chart]');
    const compareExplanation = simulationRoot.querySelector('[data-sim-comparison-explanation]');
    const timelinePanel = simulationRoot.querySelector('[data-sim-timeline]');
    const timelineList = simulationRoot.querySelector('[data-sim-timeline-list]');
    const defensePanel = simulationRoot.querySelector('[data-sim-defense-response]');
    const defenseContent = simulationRoot.querySelector('[data-sim-defense-content]');
    const detectionPanel = simulationRoot.querySelector('[data-sim-detection]');
    const detectionContent = simulationRoot.querySelector('[data-sim-detection-content]');
    const reportPanel = simulationRoot.querySelector('[data-sim-report]');
    const reportContent = simulationRoot.querySelector('[data-sim-report-content]');
    const startButton = setup.querySelector('[data-sim-start]');
    const compareButton = setup.querySelector('[data-sim-compare]');
    const csrf = setup.querySelector('[name="csrf_token"]').value;
    const help = {
      brute_force: ['Sequential guesses against one synthetic account.', 'Only the built-in demo account is used.'],
      dictionary_attack: ['A small predefined educational wordlist against one account.', 'Only the built-in demo account is used.'],
      password_spraying: ['A few shared candidates spread across multiple demo accounts.', 'This scenario uses three synthetic demo accounts.'],
      credential_stuffing: ['Fabricated username/password pairs across multiple demo accounts.', 'This scenario uses three synthetic demo accounts.']
    };
    let runs = [];
    let intervalMs = 420;
    let comparing = false;
    let shouldRun = false;
    let pumpPromise = null;
    const sleep = (ms) => new Promise((resolve) => window.setTimeout(resolve, ms));
    const api = async (url, body = {}) => {
      const response = await fetch(url, {
        method: 'POST', credentials: 'same-origin',
        headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrf},
        body: JSON.stringify(body)
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'The simulation request failed.');
      return data;
    };
    const setHidden = (element, hidden) => { element.hidden = hidden; };
    const addCell = (row, value, tag = 'td') => {
      const cell = document.createElement(tag); cell.textContent = value; row.appendChild(cell); return cell;
    };
    const formatDuration = (ms) => `${(Number(ms || 0) / 1000).toFixed(2)} s`;
    const isDone = (run) => run.details && ['completed','stopped','reset'].includes(run.details.status);
    const allDone = () => runs.length > 0 && runs.every(isDone);
    const anyRunning = () => runs.some((run)=>run.details?.status==='running');
    const anyPaused = () => runs.some((run)=>run.details?.status==='paused');
    function syncScenarioHelp() {
      const type = attackSelect.value;
      const multi = type === 'password_spraying' || type === 'credential_stuffing';
      targetSelect.value = multi ? 'multiple' : 'single';
      targetSelect.disabled = true;
      attackHelp.textContent = help[type][0];
      targetHelp.textContent = help[type][1];
    }
    attackSelect.addEventListener('change', syncScenarioHelp);
    syncScenarioHelp();
    function syncCategory() {
      const category = categorySelect.value;
      setup.querySelectorAll('.sim-password-only').forEach((field) => { field.hidden = category !== 'password'; });
      sqlScenarioLabel.hidden = category !== 'sql_injection';
      xssScenarioLabel.hidden = category !== 'xss';
      csrfScenarioLabel.hidden = category !== 'csrf';
      const info=categoryInfo[category];
      setupTitle.textContent=`Simulation Setup · ${info.title}`;
      setupDescription.textContent=info.setup;
      liveTitle.textContent=info.live;
      feedTitle.textContent=info.feed;
      safetyNote.textContent=info.note;
      defenseLabel.firstChild.textContent=info.defense;
      defenseSelect.setAttribute('aria-label',info.defense);
      defenseHelp.textContent=category==='password'?'Applies per-account thresholds, rate limiting, and temporary lockouts.':
        category==='sql_injection'?'Uses safe parameterized-query semantics in the synthetic query handler.':
        category==='xss'?'HTML-escapes the fixed sample for an inert context preview.':'Requires the known synthetic anti-CSRF token before the demo action.';
      simulationRoot.querySelector('[data-sim-comparison] h2').textContent=`${info.title} · Attack vs Defense`;
      simulationRoot.querySelector('[data-sim-defense-response] h2').textContent=`${info.title} · Defense Response`;
      simulationRoot.querySelector('[data-sim-timeline] h2').textContent=`${info.title} · Event Timeline`;
      simulationRoot.querySelector('[data-sim-detection] h2').textContent=`${info.title} · Final Result`;
      scenes.forEach((scene)=>{scene.hidden=scene.dataset.simScene!==category;});
      setHidden(live,false);
    }
    categorySelect.addEventListener('change',()=>{
      syncCategory();
      if(runs.length&&allDone()){
        runs=[];comparing=false;runsHost.replaceChildren();timelineList.replaceChildren();compareRows.replaceChildren();compareChart.replaceChildren();defenseContent.replaceChildren();
        setHidden(comparePanel,true);setHidden(defensePanel,true);setHidden(timelinePanel,true);setHidden(detectionPanel,true);setHidden(reportPanel,true);
        startButton.disabled=false;compareButton.disabled=false;renderSceneAndFeed();
      }
    });
    syncCategory();
    function renderRuns() {
      runsHost.replaceChildren();
      runs.forEach((run) => {
        const details = run.details;
        const card = document.createElement('article'); card.className = 'sim-run-card';
        const attackNames = {brute_force:'Brute Force',dictionary_attack:'Dictionary Attack',password_spraying:'Password Spraying',credential_stuffing:'Credential Stuffing'};
        const scenarioName = details?.scenario_type === 'xss'
          ? ({stored_comment:'XSS · Stored comment output',attribute_context:'XSS · HTML attribute context'}[details.config.xss_scenario] || 'XSS')
          : details?.scenario_type === 'csrf'
          ? ({missing_token:'CSRF · Request without token',valid_token:'CSRF · Valid token request',invalid_token:'CSRF · Invalid token request'}[details.config.csrf_scenario] || 'CSRF')
          : details?.scenario_type === 'sql_injection'
          ? ({authentication_bypass:'SQL Injection · Authentication query manipulation',union_exposure:'SQL Injection · UNION-style result expansion'}[details.config.sql_scenario] || 'SQL Injection')
          : attackNames[details?.config.attack_type] || 'Advanced Attack';
        const title = document.createElement('h3'); title.textContent = `${scenarioName} · ${run.label}`; card.appendChild(title);
        const status = document.createElement('p'); status.className = 'sim-run-status';
        status.textContent = details ? details.final_status : 'Starting…'; card.appendChild(status);
        const progressValue = details && isDone(run) ? 100 : run.progress || 0;
        const progress = document.createElement('progress'); progress.max = 100; progress.value = progressValue;
        progress.setAttribute('aria-label', `${run.label} progress`); card.appendChild(progress);
        const progressLabel=document.createElement('small');progressLabel.className='sim-progress-label';progressLabel.textContent=`${progressValue}% complete`;card.appendChild(progressLabel);
        const counters = document.createElement('div'); counters.className = 'sim-counters';
        const metrics = details?.scenario_type==='sql_injection' ? [
          ['Query actions',details?.attempts??0],['Rows returned',details?.rows_returned??0],['Blocked',details?.blocked_attempts??0],['Elapsed',formatDuration(details?.elapsed_ms)]
        ] : details?.scenario_type==='xss' ? [
          ['Output checks',details?.attempts??0],['Unsafe outputs',details?.unsafe_output_count??0],['Encoded outputs',details?.encoded_output_count??0],['Scripts executed',details?.scripts_executed??0],['Elapsed',formatDuration(details?.elapsed_ms)]
        ] : details?.scenario_type==='csrf' ? [
          ['Requests',details?.attempts??0],['Accepted',details?.successful_attempts??0],['Rejected',details?.blocked_attempts??0],['Theme state',details?.demo_state?.theme??'dark'],['Elapsed',formatDuration(details?.elapsed_ms)]
        ] : [
          ['Total attempts', details?.attempts ?? 0], ['Failed', details?.failed_attempts ?? 0],
          ['Successful', details?.successful_attempts ?? 0], ['Blocked', details?.blocked_attempts ?? 0],
          ['Elapsed', formatDuration(details?.elapsed_ms)]
        ];
        metrics.forEach(([label, value]) => { const item=document.createElement('div'); item.className='sim-counter'; const name=document.createElement('span'); name.textContent=label; const count=document.createElement('strong'); count.textContent=String(value); item.append(name,count); counters.appendChild(item); });
        card.appendChild(counters);
        const defense = document.createElement('p'); defense.className='sim-defense-state';
        defense.textContent = details?.scenario_type === 'xss'
          ? (details.config.defense ? 'Context-aware output encoding enabled in the inert sandbox.' : 'Hypothetical unsafe sink shown; markup stays inert.')
          : details?.scenario_type === 'csrf'
          ? (details.config.defense ? 'Anti-CSRF token validation enabled for the toy request.' : 'Token validation disabled only in this isolated state model.')
          : details?.scenario_type === 'sql_injection'
          ? (details.config.defense ? 'Parameterized-query behavior enabled in the toy sandbox.' : 'Toy vulnerable behavior enabled; no SQL is executed.')
          : details?.config.defense ? `Defense active · ${details.rate_limit_events} rate-limit event(s) · ${details.lockout_events} lockout(s)` : 'Defense disabled only in this isolated local engine.';
        card.appendChild(defense); runsHost.appendChild(card);
      });
    }
    function addSceneStat(host,label,value){const item=document.createElement('div');item.className='sim-scene-stat';const key=document.createElement('span');key.textContent=label;const val=document.createElement('strong');val.textContent=String(value);item.append(key,val);host.appendChild(item);}
    function renderSceneAndFeed(){
      const category=categorySelect.value;const current=runs[0]?.details;
      scenes.forEach((scene)=>{scene.hidden=scene.dataset.simScene!==category;scene.dataset.state=current?.status||'idle';});
      if(current){
        if(category==='password'){
          const c=current.config;
          simulationRoot.querySelector('[data-scene-password-engine]').textContent=({brute_force:'Sequential guesses',dictionary_attack:'Fixed wordlist',password_spraying:'Shared candidate spray',credential_stuffing:'Synthetic pair replay'}[c.attack_type]||'Password simulation');
          simulationRoot.querySelector('[data-scene-password-account]').textContent=current.targets.join(', ');
          simulationRoot.querySelector('[data-scene-password-state]').textContent=`${current.successful_attempts} accepted · ${current.failed_attempts} failed · ${current.blocked_attempts} blocked`;
          simulationRoot.querySelector('[data-scene-password-defense]').textContent=current.lockout_events?`${current.lockout_events} lockout(s) · ${current.rate_limit_events} rate limit(s)`:c.defense?'Monitoring attempts':'Defense disabled';
          const host=simulationRoot.querySelector('[data-scene-password-stats]');host.replaceChildren();
          [['Attempts',current.attempts],['Failed',current.failed_attempts],['Blocked',current.blocked_attempts],['Lockouts',current.lockout_events]].forEach(([k,v])=>addSceneStat(host,k,v));
        }else if(category==='sql_injection'){
          simulationRoot.querySelector('[data-scene-sql-input]').textContent=current.query_input;
          simulationRoot.querySelector('[data-scene-sql-handler]').textContent=current.config.defense?'Parameterized input':'Unsafe query model';
          simulationRoot.querySelector('[data-scene-sql-mode]').textContent=current.attempts?current.final_status:'Ready to evaluate fixed input';
          simulationRoot.querySelector('[data-scene-sql-rows]').textContent=current.rows_returned;
          simulationRoot.querySelector('[data-scene-sql-total]').textContent=current.fixture_rows;
          simulationRoot.querySelector('[data-scene-sql-result]').textContent=current.query_result;
        }else if(category==='xss'){
          simulationRoot.querySelector('[data-scene-xss-input]').textContent=current.input_sample;
          simulationRoot.querySelector('[data-scene-xss-context]').textContent=current.rendering_context;
          simulationRoot.querySelector('[data-scene-xss-mode]').textContent=current.config.defense?'Context-aware encoding enabled':'Hypothetical unescaped sink';
          simulationRoot.querySelector('[data-scene-xss-output]').textContent=current.output_preview;
          simulationRoot.querySelector('[data-scene-xss-result]').textContent=`${current.scripts_executed} scripts executed · ${current.encoded_output_count} encoded output(s)`;
          const host=simulationRoot.querySelector('[data-scene-xss-stats]');host.replaceChildren();
          [['Unsafe output paths',current.unsafe_output_count],['Encoded outputs',current.encoded_output_count],['Script execution',current.scripts_executed]].forEach(([k,v])=>addSceneStat(host,k,v));
        }else if(category==='csrf'){
          simulationRoot.querySelector('[data-scene-csrf-source]').textContent=current.request_source;
          simulationRoot.querySelector('[data-scene-csrf-validator]').textContent=current.attempts?(current.request_accepted?'Request accepted':'Request rejected'):'Waiting for request';
          simulationRoot.querySelector('[data-scene-csrf-token]').textContent=current.token_validated===null?'Token check pending':current.token_validated?'Token valid':'Token missing or invalid';
          simulationRoot.querySelector('[data-scene-csrf-state]').textContent=`theme = ${current.demo_state.theme}`;
          simulationRoot.querySelector('[data-scene-csrf-action]').textContent=current.action;
          simulationRoot.querySelector('[data-scene-csrf-outcome]').textContent=current.final_status;
        }
      }else{
        simulationRoot.querySelectorAll('[data-scene-password-stats],[data-scene-xss-stats]').forEach(host=>host.replaceChildren());
        ['[data-scene-password-engine]','[data-scene-password-state]','[data-scene-password-defense]','[data-scene-sql-handler]','[data-scene-sql-mode]','[data-scene-sql-result]','[data-scene-xss-output]','[data-scene-xss-mode]','[data-scene-xss-result]','[data-scene-csrf-validator]','[data-scene-csrf-token]','[data-scene-csrf-outcome]'].forEach(selector=>{const node=simulationRoot.querySelector(selector);node.textContent='Waiting for run';});
        simulationRoot.querySelector('[data-scene-password-account]').textContent='demo-alpha';
        simulationRoot.querySelector('[data-scene-sql-input]').textContent='Fixed sample';
        simulationRoot.querySelector('[data-scene-sql-rows]').textContent='0';
        simulationRoot.querySelector('[data-scene-xss-input]').textContent='Fixed inert sample';
        simulationRoot.querySelector('[data-scene-xss-context]').textContent='Text output';
        simulationRoot.querySelector('[data-scene-csrf-source]').textContent='Untrusted cross-site source';
        simulationRoot.querySelector('[data-scene-csrf-state]').textContent='theme = dark';
        simulationRoot.querySelector('[data-scene-csrf-action]').textContent='Set demo theme to light';
      }
      const events=[];runs.forEach(run=>(run.details?.events||[]).forEach(event=>events.push({...event,label:run.label})));
      events.sort((a,b)=>a.elapsed_ms-b.elapsed_ms||a.label.localeCompare(b.label));feedList.replaceChildren();
      feedCount.textContent=`${events.length} recorded event${events.length===1?'':'s'}`;
      if(!events.length){const item=document.createElement('li');item.className='sim-feed-empty';item.textContent='Start a simulation to record scenario events.';feedList.appendChild(item);return;}
      events.slice(-8).reverse().forEach(event=>{const item=document.createElement('li');item.className=`sim-feed-event feed-${event.category||'system'}`;const head=document.createElement('strong');head.textContent=`${event.label} · ${event.description} · ${event.status}`;const detail=document.createElement('small');detail.textContent=event.detail;item.append(head,detail);feedList.appendChild(item);});
    }
    function renderComparison() {
      if (!comparing || runs.length !== 2 || !runs.every((run) => run.details)) { setHidden(comparePanel, true); return; }
      const without = runs.find((run) => !run.defense)?.details;
      const withDefense = runs.find((run) => run.defense)?.details;
      if (!without || !withDefense) return;
      setHidden(comparePanel, false); compareRows.replaceChildren();
      const category=without.scenario_type||'password';
      const rows=category==='sql_injection' ? [
        ['Query actions',without.attempts,withDefense.attempts],['Synthetic rows returned',without.rows_returned,withDefense.rows_returned],
        ['Injection actions blocked',without.blocked_attempts,withDefense.blocked_attempts],['Query result',without.query_result,withDefense.query_result]
      ] : category==='xss' ? [
        ['Output checks',without.attempts,withDefense.attempts],['Unsafe output paths',without.unsafe_output_count,withDefense.unsafe_output_count],
        ['Encoded outputs',without.encoded_output_count,withDefense.encoded_output_count],['Scripts executed',without.scripts_executed,withDefense.scripts_executed]
      ] : category==='csrf' ? [
        ['Requests evaluated',without.attempts,withDefense.attempts],['Requests accepted',without.successful_attempts,withDefense.successful_attempts],
        ['Requests rejected',without.blocked_attempts,withDefense.blocked_attempts],['Resulting theme',without.demo_state.theme,withDefense.demo_state.theme]
      ] : [
        ['Total attempts', without.attempts, withDefense.attempts],['Failed attempts', without.failed_attempts, withDefense.failed_attempts],
        ['Successful attempts', without.successful_attempts, withDefense.successful_attempts],['Blocked attempts', without.blocked_attempts, withDefense.blocked_attempts],
        ['Rate-limit events', without.rate_limit_events, withDefense.rate_limit_events],['Temporary lockouts', without.lockout_events, withDefense.lockout_events]
      ];
      rows.push(['Elapsed duration',formatDuration(without.elapsed_ms),formatDuration(withDefense.elapsed_ms)],['Result',without.final_status,withDefense.final_status]);
      rows.forEach((values) => { const row=document.createElement('tr'); values.forEach((value,index)=>addCell(row,String(value),index===0?'th':'td')); compareRows.appendChild(row); });
      compareChart.replaceChildren();
      const chartStats=category==='sql_injection'?[['Rows returned',without.rows_returned,withDefense.rows_returned],['Blocked',without.blocked_attempts,withDefense.blocked_attempts]]:
        category==='xss'?[['Unsafe output',without.unsafe_output_count,withDefense.unsafe_output_count],['Encoded output',without.encoded_output_count,withDefense.encoded_output_count]]:
        category==='csrf'?[['Accepted',without.successful_attempts,withDefense.successful_attempts],['Rejected',without.blocked_attempts,withDefense.blocked_attempts]]:
        [['Attempts',without.attempts,withDefense.attempts],['Failures',without.failed_attempts,withDefense.failed_attempts],['Successes',without.successful_attempts,withDefense.successful_attempts],['Blocked',without.blocked_attempts,withDefense.blocked_attempts]];
      chartStats.forEach(([label,left,right])=>{
        const max=Math.max(Number(left),Number(right),1);const row=document.createElement('div');row.className='sim-chart-row';
        const title=document.createElement('strong');title.textContent=label;row.appendChild(title);
        [[`Without Defense · ${left}`,left,'without'],[`With Defense · ${right}`,right,'with']].forEach(([name,value,kind])=>{
          const bar=document.createElement('div');bar.className=`sim-chart-bar ${kind}`;bar.setAttribute('role','img');bar.setAttribute('aria-label',`${name} recorded`);
          const fill=document.createElement('span');fill.style.width=`${Math.round(Number(value)/max*100)}%`;
          const caption=document.createElement('small');caption.textContent=name;bar.append(fill,caption);row.appendChild(bar);
        });compareChart.appendChild(row);
      });
      const scenarioField={password:'attack_type',sql_injection:'sql_scenario',xss:'xss_scenario',csrf:'csrf_scenario'}[without.scenario_type];
      const sameInputs = without.scenario_type===withDefense.scenario_type &&
        without.config[scenarioField]===withDefense.config[scenarioField] &&
        (without.scenario_type!=='password' || without.config.password_profile===withDefense.config.password_profile && without.config.target_mode===withDefense.config.target_mode);
      compareExplanation.textContent = sameInputs
        ? (withDefense.blocked_attempts ? `For identical synthetic inputs, the defense blocked ${withDefense.blocked_attempts} simulated action(s). Outcomes above are based on each run’s recorded state and events.` : 'For identical synthetic inputs, no actions were blocked during the defended run; the recorded state and events show the observed result.')
        : 'The run settings differ, so this comparison is not considered a matched-input comparison.';
    }
    function renderTimeline() {
      const events=[];
      runs.forEach((run)=> (run.details?.events||[]).forEach((event)=>events.push({...event,label:run.label})));
      events.sort((a,b)=>a.elapsed_ms-b.elapsed_ms || a.label.localeCompare(b.label));
      timelineList.replaceChildren();
      events.forEach((event)=>{const item=document.createElement('li');item.className=`timeline-${event.category||'system'} timeline-${event.status}`;const head=document.createElement('strong');head.textContent=`${formatDuration(event.elapsed_ms)} · ${event.label} · ${event.category||'system'} event · ${event.description} · ${event.status}`;const detail=document.createElement('p');detail.textContent=event.detail;item.append(head,detail);timelineList.appendChild(item);});
      setHidden(timelinePanel, events.length===0);
    }
    function renderDefenseResponse() {
      const items=[];
      runs.forEach((run)=>{
        const defenseEvents=(run.details?.events||[]).filter((event)=>event.category==='defense');
        items.push({label:run.label,enabled:Boolean(run.defense),events:defenseEvents});
      });
      if (!items.length) { setHidden(defensePanel,true); return; }
      defenseContent.replaceChildren();
      items.forEach((item)=>{
        const block=document.createElement('div');block.className='sim-final-block';
        const title=document.createElement('h3');title.textContent=`${item.label} · ${item.enabled?'Defense enabled':'Defense disabled in isolated engine'}`;block.appendChild(title);
        if (!item.enabled || !item.events.length) {const note=document.createElement('p');note.textContent=item.enabled?'No defense-triggered state change was recorded in this run.':'The vulnerable behavior is restricted to this synthetic sandbox; AuthGuard protections remain unchanged.';block.appendChild(note);}
        item.events.forEach((event)=>{const line=document.createElement('p');line.className=`defense-event defense-${event.status}`;line.textContent=`${formatDuration(event.elapsed_ms)} · ${event.description}: ${event.detail}`;block.appendChild(line);});
        defenseContent.appendChild(block);
      });
      setHidden(defensePanel,false);
    }
    function renderFinalSections() {
      const finished=runs.filter(isDone);
      if (!finished.length) return;
      detectionContent.replaceChildren();
      finished.forEach((run)=>{const block=document.createElement('div');block.className='sim-final-block';const title=document.createElement('h3');title.textContent=`${run.label}: ${run.details.classification?.name||'Unclassified simulation'}`;const explanation=document.createElement('p');explanation.textContent=run.details.classification?.explanation||'';const evidence=document.createElement('p');evidence.textContent=`Observed characteristics: ${run.details.classification?.evidence||'No attempt pattern recorded.'}`;block.append(title,explanation,evidence);(run.details.classification?.indicators||[]).forEach((text)=>{const p=document.createElement('p');p.textContent=`Indicator: ${text}`;block.appendChild(p);});(run.details.recommendations||[]).forEach((text)=>{const p=document.createElement('p');p.textContent=`Recommendation: ${text}`;block.appendChild(p);});detectionContent.appendChild(block);});
      setHidden(detectionPanel,false);
      reportContent.replaceChildren();
      finished.forEach((run)=>{const d=run.details;const block=document.createElement('div');block.className='sim-final-block';const title=document.createElement('h3');title.textContent=`Simulation #${run.id} · ${run.label} · ${d.classification?.name||'Unclassified'}`;block.appendChild(title);const overview=document.createElement('p');overview.textContent=`Started: ${d.started_at} · Completed: ${d.ended_at||'Not completed'} · Scenario: ${d.classification?.name||'Unclassified'} · Target: ${d.targets.join(', ')} · Defense: ${d.config.defense?'On':'Off'} · Outcome: ${d.final_status} · Status: ${d.status}`;block.appendChild(overview);const stats=document.createElement('p');stats.textContent=`Actions: ${d.attempts} · Accepted: ${d.successful_attempts} · Rejected: ${d.blocked_attempts} · Elapsed: ${formatDuration(d.elapsed_ms)}${d.candidate_count?` · Candidates: ${d.candidate_count}`:''}${d.rows_returned!==undefined?` · Synthetic rows returned: ${d.rows_returned}`:''}${d.unsafe_output_count!==undefined?` · Unsafe outputs: ${d.unsafe_output_count} · Encoded outputs: ${d.encoded_output_count} · Executed scripts: ${d.scripts_executed}`:''}${d.demo_state?` · Demo state: theme ${d.demo_state.theme}`:''}`;block.appendChild(stats);const defense=document.createElement('p');defense.textContent=`Defense analysis: ${d.defense_analysis?.attempts_blocked??d.blocked_attempts} action(s) blocked; rate limiting ${d.defense_analysis?.rate_limiting_activated?'activated':'not activated'}; lockout ${d.defense_analysis?.lockout_triggered?'triggered':'not triggered'}.`;block.appendChild(defense);if(d.status==='completed'){const aiLink=document.createElement('a');aiLink.className='primary';aiLink.textContent='Explain This Simulation →';aiLink.href=simulationRoot.dataset.assistantUrl+'&ref='+encodeURIComponent(run.id);block.appendChild(aiLink);}reportContent.appendChild(block);});
      setHidden(reportPanel,false);
    }
    function update() {
      renderSceneAndFeed(); renderRuns(); renderComparison(); renderDefenseResponse(); renderTimeline();
      pauseButton.disabled=!anyRunning();
      resumeButton.disabled=!anyPaused();
      nextStepButton.disabled=!anyPaused();
      stopButton.disabled=allDone() || runs.length===0;
      if (allDone()) {
        stopButton.disabled=true;
        liveStatus.textContent='Simulation finished. Review the recorded events and report below.';
        renderFinalSections();
        startButton.disabled=false; compareButton.disabled=false;categorySelect.disabled=false;
      } else if (anyPaused() && !anyRunning()) {
        liveStatus.textContent='Simulation paused. Resume or advance one event at a time.';
      } else if (anyRunning()) {
        liveStatus.textContent='Simulation running · events are recorded as each synthetic attempt is processed.';
      }
    }
    async function pump() {
      while(shouldRun && !allDone()) {
        for(const run of runs) {
          if(!shouldRun) break;
          if(run.details?.status!=='running') continue;
          const result=await api(`/simulation/${run.id}/step`);
          run.details=result.run;run.progress=result.progress;update();
        }
        if(shouldRun && !allDone()) await sleep(intervalMs);
      }
    }
    async function start(compare) {
      if (!setup.reportValidity()) return;
      shouldRun=false; comparing=compare; runs=[]; errorBox.hidden=true; errorBox.textContent='';
      setHidden(live,false); setHidden(comparePanel,true); setHidden(defensePanel,true); setHidden(timelinePanel,true); setHidden(detectionPanel,true); setHidden(reportPanel,true);
      startButton.disabled=true; compareButton.disabled=true; stopButton.disabled=true; liveStatus.textContent='Initializing the local simulation…';
      categorySelect.disabled=true;
      try {
        const executionMode=setup.elements.execution_mode.value;
        const data=await api(simulationRoot.dataset.startUrl,{
          simulation_category:categorySelect.value,sql_scenario:setup.elements.sql_scenario.value,
          xss_scenario:setup.elements.xss_scenario.value,
          csrf_scenario:setup.elements.csrf_scenario.value,
          attack_type:attackSelect.value,target_mode:targetSelect.value,
          password_profile:setup.elements.password_profile.value,
          defense_mode:setup.elements.defense_mode.value,
          max_failed_attempts:Number(setup.elements.max_failed_attempts.value),
          speed:setup.elements.speed.value,execution_mode:executionMode,compare
        });
        intervalMs=data.interval_ms;
        runs=data.runs.map((run)=>({...run,progress:Math.round(100*run.details.cursor/Math.max(1,run.details.expected_attempts))}));
        update();
        if(executionMode==='continuous') {
          shouldRun=true;update();pumpPromise=pump();await pumpPromise;
        }
      } catch(error) {
        errorBox.textContent=error.message; errorBox.hidden=false; liveStatus.textContent='The simulation could not continue.';
        stopButton.disabled=true;
        categorySelect.disabled=false;
        shouldRun=false;
        if(runs.length) await Promise.allSettled(runs.filter((run)=>!isDone(run)).map((run)=>api(`/simulation/${run.id}/stop`)));
      } finally {
        if(allDone()) {startButton.disabled=false;compareButton.disabled=false;}
      }
    }
    startButton.addEventListener('click',()=>start(false));
    compareButton.addEventListener('click',()=>start(true));
    pauseButton.addEventListener('click',async()=>{
      shouldRun=false;
      if(pumpPromise) await pumpPromise.catch(()=>{});
      await Promise.all(runs.filter((run)=>run.details?.status==='running').map(async(run)=>{
        const result=await api(`/simulation/${run.id}/pause`);run.details=result.run;
      }));
      update();
    });
    resumeButton.addEventListener('click',async()=>{
      try {
        await Promise.all(runs.filter((run)=>run.details?.status==='paused').map(async(run)=>{
          const result=await api(`/simulation/${run.id}/resume`);run.details=result.run;
        }));
        shouldRun=true;update();pumpPromise=pump();await pumpPromise;
      } catch(error) {errorBox.textContent=error.message;errorBox.hidden=false;}
    });
    nextStepButton.addEventListener('click',async()=>{
      shouldRun=false;
      try {
        await Promise.all(runs.filter((run)=>run.details?.status==='paused').map(async(run)=>{
          const result=await api(`/simulation/${run.id}/step`,{step_once:true});run.details=result.run;run.progress=result.progress;
        }));
        update();
      } catch(error) {errorBox.textContent=error.message;errorBox.hidden=false;}
    });
    stopButton.addEventListener('click',async()=>{
      shouldRun=false;
      if(pumpPromise) await pumpPromise.catch(()=>{});
      stopButton.disabled=true;
      const active=runs.filter((run)=>!isDone(run));
      await Promise.all(active.map(async(run)=>{try{const data=await api(`/simulation/${run.id}/stop`);run.details=data.run;run.progress=100;}catch(error){errorBox.textContent=error.message;errorBox.hidden=false;}}));
      update();if(allDone()){startButton.disabled=false;compareButton.disabled=false;}
    });
    resetButton.addEventListener('click',async()=>{
      shouldRun=false;
      if(pumpPromise) await pumpPromise.catch(()=>{});
      await Promise.all(runs.filter((run)=>!isDone(run)).map((run)=>api(`/simulation/${run.id}/reset`).catch(()=>null)));
      runs=[]; comparing=false; runsHost.replaceChildren(); timelineList.replaceChildren(); compareRows.replaceChildren(); compareChart.replaceChildren(); defenseContent.replaceChildren();
      setHidden(comparePanel,true);setHidden(defensePanel,true);setHidden(timelinePanel,true);setHidden(detectionPanel,true);setHidden(reportPanel,true);
      errorBox.hidden=true;startButton.disabled=false;compareButton.disabled=false;categorySelect.disabled=false;pauseButton.disabled=true;resumeButton.disabled=true;nextStepButton.disabled=true;stopButton.disabled=true;renderSceneAndFeed();
    });
  }

  const input = document.getElementById('password-input');
  const output = document.getElementById('strength-live');
  if (!input || !output) return;

  const commonPasswords = new Set(['password', 'password123', 'qwerty', '123456', 'letmein', 'welcome', 'admin']);
  const suggestionPanel=document.getElementById('password-suggestions');
  const originalLabel=suggestionPanel.querySelector('[data-suggestion-original]');
  const weaknessList=suggestionPanel.querySelector('[data-suggestion-weaknesses]');
  const suggestionList=suggestionPanel.querySelector('[data-suggestion-list]');
  const suggestionStatus=suggestionPanel.querySelector('[data-suggestion-status]');
  const anotherButton=suggestionPanel.querySelector('[data-generate-another]');
  let suggestions=[];
  const commonFragments=[...commonPasswords,'admin123','password','qwerty','letmein','welcome','1234','abcd','qwer','asdf','9876'];
  function evaluatePassword(password){
    const passwordLength = [...password].length;
    const checks = [
      passwordLength >= 12,
      /[a-z]/.test(password),
      /[A-Z]/.test(password),
      /\d/.test(password),
      /[^A-Za-z0-9]/.test(password)
    ];
    let score = checks[0] ? 2 : 0;
    for (let i = 1; i < checks.length; i += 1) if (checks[i]) score += 1;
    const lower = password.toLowerCase();
    const common = commonPasswords.has(lower) ||
      ['password', 'qwerty', 'admin123', 'letmein', 'welcome'].some(word => lower.includes(word));
    const predictable = /(.)\1{2,}|1234|abcd|qwer|asdf|9876/i.test(password);
    if (common) score -= 3;
    if (predictable) score -= 1;
    score = Math.max(0, Math.min(6, score));

    const level = score === 6 && passwordLength >= 12 && !common && !predictable
      ? 'Strong'
      : (score >= 3 ? 'Medium' : 'Weak');
    const weaknesses = [];
    if (!checks[0]) weaknesses.push('Use at least 12 characters.');
    if (!checks[1]) weaknesses.push('Add lowercase letters.');
    if (!checks[2]) weaknesses.push('Add uppercase letters.');
    if (!checks[3]) weaknesses.push('Add numbers.');
    if (!checks[4]) weaknesses.push('Add symbols.');
    if (common) weaknesses.push('Avoid common passwords and predictable words.');
    if (predictable) weaknesses.push('Avoid repeated characters, keyboard patterns, and sequences.');
    return {score,level,weaknesses};
  }
  function secureIndex(max){
    if(!window.crypto?.getRandomValues) throw new Error('Secure random generation is not available in this browser.');
    const value=new Uint32Array(1);window.crypto.getRandomValues(value);return value[0]%max;
  }
  function secureText(alphabet,length){
    let result='';for(let i=0;i<length;i++)result+=alphabet[secureIndex(alphabet.length)];return result;
  }
  function personalFragments(password){
    const token=(password.match(/[A-Za-z0-9]{2,}/g)||[]).sort((a,b)=>b.length-a.length)[0]||
      [...password].filter(char=>!(/\s/.test(char))).join('');
    if(!token)return ['x'];
    const fragments=[];
    const add=(fragment)=>{
      const lower=fragment.toLowerCase();
      if(!fragment||fragments.includes(fragment)||/(.)\1{2,}|1234|abcd|qwer|asdf|9876/i.test(fragment)||
          commonFragments.some(pattern=>pattern.includes(lower)&&lower.length>=3))return;
      fragments.push(fragment);
    };
    for(let length=Math.min(5,token.length);length>=2;length--){
      for(let start=0;start+length<=token.length;start++)add(token.slice(start,start+length));
    }
    if(!fragments.length){
      for(let stride=2;stride<=token.length&&!fragments.length;stride++){
        let sample='';for(let i=0;i<token.length&&sample.length<5;i+=stride)sample+=token[i];add(sample);
      }
    }
    return fragments.length?fragments:[token.slice(0,1)];
  }
  function createStrongCandidates(password,previous=[]){
    const fragments=personalFragments(password);const known=new Set(previous);const results=[];
    const upper='ABCDEFGHJKLMNPQRSTUVWXYZ',lower='abcdefghijkmnopqrstuvwxyz',digits='23456789',symbols='!#$%&*+-=?@^_';
    for(let suggestion=0;suggestion<3;suggestion++){
      let accepted=null;
      for(let attempt=0;attempt<40&&!accepted;attempt++){
        const fragment=fragments[secureIndex(fragments.length)];
        const candidate=secureText(upper,1)+secureText(lower,2)+secureText(lower,2)+fragment+
          secureText(symbols,1)+secureText(digits,1)+secureText(lower,3)+secureText(upper,1)+
          secureText(digits,3)+secureText(symbols,1);
        const assessment=evaluatePassword(candidate);
        if(candidate!==password&&!known.has(candidate)&&assessment.level==='Strong'){
          known.add(candidate);accepted={value:candidate,assessment,fragment};
        }
      }
      if(accepted)results.push(accepted);
    }
    return results;
  }
  function showSuggestions(){
    const password=input.value;
    if(!password){
      suggestionPanel.hidden=true;suggestions=[];suggestionList.replaceChildren();weaknessList.replaceChildren();suggestionStatus.textContent='';
      output.textContent='Strength feedback appears as you type.';output.dataset.level='';return;
    }
    const assessment=evaluatePassword(password);
    output.textContent = assessment.level + ' (' + assessment.score + '/6) — ' +
      (assessment.weaknesses.length ? assessment.weaknesses.join('; ') : 'good variety; use a unique password');
    output.dataset.level = assessment.level.toLowerCase();
    if(assessment.level==='Strong'){
      suggestionPanel.hidden=true;suggestions=[];suggestionList.replaceChildren();weaknessList.replaceChildren();suggestionStatus.textContent='';return;
    }
    originalLabel.textContent=`Original password · ${assessment.level} · ${assessment.score}/6`;
    weaknessList.replaceChildren();assessment.weaknesses.forEach(issue=>{const item=document.createElement('li');item.textContent=issue;weaknessList.appendChild(item);});
    suggestionPanel.hidden=false;suggestionStatus.textContent='';
    try{suggestions=createStrongCandidates(password);renderSuggestionCards();}
    catch(_error){suggestions=[];suggestionList.replaceChildren();suggestionStatus.textContent='Personalized suggestions require secure browser randomness.';}
  }
  function renderSuggestionCards(){
    suggestionList.replaceChildren();
    suggestions.forEach((suggestion,index)=>{
      const card=document.createElement('article');card.className='password-suggestion-card';
      const header=document.createElement('header');const strength=document.createElement('strong');
      strength.textContent=`Suggestion ${index+1} · ${suggestion.assessment.level} (${suggestion.assessment.score}/6)`;
      const copy=document.createElement('button');copy.type='button';copy.className='password-copy';copy.textContent='Copy';
      copy.addEventListener('click',async()=>{
        try{await navigator.clipboard.writeText(suggestion.value);suggestionStatus.textContent=`Suggestion ${index+1} copied.`;}
        catch(_error){suggestionStatus.textContent='Clipboard access was unavailable; select and copy the suggestion instead.';}
      });
      header.append(strength,copy);const value=document.createElement('code');value.textContent=suggestion.value;
      const explanation=document.createElement('p');explanation.textContent=`Uses a short fragment from your input in a new randomized structure, adding length and all required character categories. Existing password material is still reused.`;
      card.append(header,value,explanation);suggestionList.appendChild(card);
    });
  }
  input.addEventListener('input',showSuggestions);
  anotherButton.addEventListener('click',()=>{
    if(!input.value||suggestionPanel.hidden)return;
    try{
      const refreshed=createStrongCandidates(input.value,suggestions.map(item=>item.value));
      if(refreshed.length<2){suggestionStatus.textContent='Could not generate fresh candidates; try again.';return;}
      suggestions=refreshed;renderSuggestionCards();suggestionStatus.textContent='Generated fresh personalized suggestions.';
    }catch(_error){suggestionStatus.textContent='Secure random generation is not available in this browser.';}
  });
  window.addEventListener('pagehide',()=>{
    input.value='';suggestions=[];suggestionList.replaceChildren();weaknessList.replaceChildren();suggestionPanel.hidden=true;output.textContent='';output.dataset.level='';
  });
});




document.addEventListener('DOMContentLoaded', () => {
  const root=document.querySelector('[data-assistant]');
  if(!root)return;
  const form=root.querySelector('[data-assistant-form]');
  const input=root.querySelector('[data-assistant-input]');
  const messages=root.querySelector('[data-assistant-messages]');
  const error=root.querySelector('[data-assistant-error]');
  const send=root.querySelector('[data-assistant-send]');
  const clear=root.querySelector('[data-assistant-clear]');
  const suggestions=[...root.querySelectorAll('[data-assistant-suggestion]')];
  let history=[];let activeRequest=null;let conversationGeneration=0;
  function integrityNotice(reply){
    return /[\u0600-\u06ff]/.test(reply||'')
      ? 'تم إخفاء الشرح لأنه لم يجتز التحقق من بيانات السجل. راجع لوحة Verified Data للقيم المعتمدة.'
      : 'This AI explanation was withheld because it did not pass saved-record validation. Use the separate Verified Data panel for authoritative values.';
  }
  function addMessage(role,content,labelText){
    const item=document.createElement('article');item.className=`assistant-message assistant-${role}`;
    const label=document.createElement('strong');label.textContent=role==='user'?'You':(labelText||'AI explanation · Not authoritative');
    const body=document.createElement('p');body.textContent=content;
    item.append(label,body);messages.appendChild(item);item.scrollIntoView({block:'nearest'});
  }
  suggestions.forEach(button=>button.addEventListener('click',()=>{input.value=button.dataset.assistantSuggestion||'';input.focus();}));
  form.addEventListener('submit',async(event)=>{
    event.preventDefault();const message=input.value.trim();
    if(!message||message.length>2000)return;
    error.hidden=true;error.textContent='';addMessage('user',message);input.value='';send.disabled=true;send.textContent='Thinking…';root.setAttribute('aria-busy','true');
    const requestController=new AbortController();const requestGeneration=conversationGeneration;activeRequest=requestController;
    try{
      const response=await fetch(root.dataset.endpoint,{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':root.dataset.csrf,'Cache-Control':'no-store'},cache:'no-store',body:JSON.stringify({message,history,context:root.dataset.context||'chat',ref:root.dataset.ref||''}),signal:requestController.signal});
      const data=await response.json();if(!response.ok)throw new Error(data.error||'The assistant could not answer. Try again.');
      if(requestGeneration!==conversationGeneration||activeRequest!==requestController)return;
      if(typeof data.reply!=='string')throw new Error('The assistant returned an invalid response.');
      const suppressed=data.reply_suppressed===true;
      const displayedReply=suppressed?integrityNotice(data.reply):data.reply;
      addMessage('assistant',displayedReply,suppressed?'Integrity check · response withheld':'AI explanation · Not authoritative');
      history.push({role:'user',content:message});
      if(!suppressed)history.push({role:'assistant',content:data.reply.slice(0,1200)});
      history=history.slice(-6);
    }catch(err){if(requestGeneration===conversationGeneration&&err.name!=='AbortError'){error.textContent=err.message||'The assistant is unavailable. Try again.';error.hidden=false;}}
    finally{if(activeRequest===requestController){activeRequest=null;send.disabled=false;send.textContent='Send';root.removeAttribute('aria-busy');input.focus();}}
  });
  clear.addEventListener('click',()=>{conversationGeneration++;if(activeRequest)activeRequest.abort();activeRequest=null;history=[];messages.replaceChildren();error.hidden=true;error.textContent='';input.value='';send.disabled=root.dataset.configured!=='true';send.textContent='Send';root.removeAttribute('aria-busy');input.focus();});
});
