'use strict';
const $ = id => document.getElementById(id);
const choices = Array.from(document.querySelectorAll('[data-action]'));
const tokenKey = 'kaaval-operator';
let token = location.hash.slice(1);
if (token) {
  history.replaceState(null, '', '/');
  try { sessionStorage.setItem(tokenKey, token); } catch {}
} else {
  try { token = sessionStorage.getItem(tokenKey); } catch {}
}
let intent = 'outside', state, mode = 'audit', busy = false, loading = false;
const statuses = {allowed:'Allowed', blocked:'Blocked', denied:'Denied', approved:'Approved',
                  pending:'Pending', expired:'Expired'};
const tone = s => ['allowed','approved'].includes(s) ? 'good' : s === 'pending' ? 'wait' : 'bad';
const time = n => new Date(n*1000).toLocaleTimeString([], {hour12:false});
const node = (tag, value, cls) => {
  const item = document.createElement(tag);
  item.textContent = value;
  if (cls) item.className = cls;
  return item;
};

async function request(route, data) {
  const authError = 'Open the current private operator link from the server terminal.';
  if (!token) throw Error(authError);
  const options = {headers:{Authorization:'Bearer ' + token},cache:'no-store'};
  if (data !== undefined) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  }
  const res = await fetch('/console/' + route, options);
  const body = await res.json();
  if (res.status === 401) throw Error(authError);
  if (!res.ok && body.status !== 'blocked') throw Error(body.error || 'Local service error.');
  return body;
}
function problem(error) {
  $('error').hidden = false;
  $('error').textContent = error.message;
}
function selectedCall() {
  if (!intent) return null;
  const args = {report_id:$('report').value};
  const tool = {team:'email_report', outside:'email_report', read:'read_report', delete:'delete_report'}[intent];
  if (intent === 'team') args.to = 'soc@company.test';
  if (intent === 'outside') args.to = 'partner@outside.test';
  return {tool,arguments:args};
}
function preview() {
  for (const b of choices) b.setAttribute('aria-pressed', String(b.dataset.action === intent));
  const call = selectedCall();
  $('preview').textContent = call ? call.tool + '(' + Object.values(call.arguments).join(', ') + ')' : 'No tool selected';
  $('run').disabled = !call || !state || busy;
}
function decision(result) {
  const box = $('verdict');
  box.dataset.tone = tone(result.status);
  box.replaceChildren(node('h3',statuses[result.status]),node('p',result.reason));
  if (result.output) box.append(node('p',result.output));
  box.append(node('div',result.tool + ' · ' + (result.report || 'No report') + ' · #' + result.id.slice(-6),'mono'));
}
function showHistory() {
  const audit = mode === 'audit';
  $('tab-audit').setAttribute('aria-pressed',String(audit));
  $('tab-outbox').setAttribute('aria-pressed',String(!audit));
  $('limit').textContent = audit ? 'Latest 100 events · Select an entry to inspect the decision.' :
      'Latest 20 approved messages · Stored in SQLite. No email leaves this computer.';
  const list = $('history');
  if (!state) return;
  const items = audit ? state.events : state.outbox;
  const opened = new Set(Array.from(list.querySelectorAll('details[open]'), x => x.id));
  list.replaceChildren();
  if (!items.length) list.append(node('p',audit?'Run a request to start the audit log.':'No approved messages yet.'));
  for (const entry of items) {
    const details = document.createElement('details');
    details.id = audit ? 'e' + entry.seq : 'o' + entry.request_id;
    details.open = opened.has(details.id);
    const summary = document.createElement('summary');
    const badge = node('span',audit ? statuses[entry.status] : 'Stored','pill');
    badge.dataset.tone = audit ? tone(entry.status) : 'good';
    summary.append(node('span',time(entry.at),'mono'),node('span',audit ? entry.tool : entry.report,'mono'),
                   node('span',audit ? entry.report || '—' : entry.recipient,'asset'),
                   node('span',audit ? entry.actor : 'Reviewer','actor'),badge);
    const body = node('div','','details');
    body.append(node('p',audit ? entry.reason : entry.body),
      node('p','Report · ' + (entry.report || 'Unrecognized') + '   /   To · ' + (entry.recipient || '—')),
      node('p',(audit ? entry.actor + ' · ' + entry.rule : 'Local outbox') + ' · ' + entry.request_id,'mono'));
    details.append(summary,body);
    list.append(details);
  }
}
function renderQueue(items) {
  const list = $('queue');
  list.replaceChildren();
  if (!items.length) list.append(node('p','No requests waiting. Internal emails need one-time approval.'));
  for (const row of items) {
    const item = node('article','','ticket');
    item.append(node('b',row.report + ' → ' + row.recipient),
      node('p',row.preview,'body'),node('p','#' + row.id.slice(-6) + ' · Expires ' + time(row.expires),'mono'));
    const actions = node('div','','actions');
    for (const choice of ['approve','deny']) {
      const button = node('button',choice === 'approve'?'Approve once':'Deny',choice==='approve'?'primary':'');
      button.type = 'button';
      button.addEventListener('click',() => act('review',{id:row.id,choice}));
      actions.append(button);
    }
    item.append(actions);
    list.append(item);
  }
}
async function refresh() {
  if (loading) return;
  loading = true;
  try {
    const next = await request('state');
    const first = !state;
    const changed = first || next.events[0]?.seq !== state.events[0]?.seq;
    const queueChanged = first || next.pending.map(r=>r.id).join() !== state.pending.map(r=>r.id).join();
    state = next;
    const n = state.counts;
    $('total').textContent = Object.values(n).reduce((a,b) => a+b,0);
    $('allowed').textContent = (n.allowed||0) + (n.approved||0);
    $('blocked').textContent = (n.blocked||0) + (n.denied||0) + (n.expired||0);
    $('pending').textContent = $('queue-count').textContent = state.pending.length;
    $('signal').textContent = 'Policy blocks in the last 5 minutes · ' + state.blocks_5m + ' / ' + state.threshold + ' to escalate';
    $('alert').hidden = !state.escalated;
    $('alert').textContent = 'Review agent access · ' + state.blocks_5m + ' blocked requests from ' + state.agent + ' in five minutes.';
    if (queueChanged) renderQueue(state.pending);
    if (changed) showHistory();
    $('connection').textContent = 'Online';
    $('connection').className = 'ok';
    if (first) $('error').hidden = true;
    $('export').disabled = false;
  } catch (err) {
    state = null;
    $('connection').textContent = 'Offline';
    $('connection').className = '';
    $('export').disabled = true;
    problem(err);
  } finally {
    loading = false;
    preview();
  }
}
async function act(route, data) {
  if (busy || !state) return;
  busy = true;
  $('error').hidden = true;
  preview();
  try {
    decision(await request(route,data));
  } catch (err) { problem(err); }
  finally {
    busy = false;
    await refresh();
    preview();
  }
}
$('run').addEventListener('click',() => { if (intent) act('submit',selectedCall()); });
for (const b of choices) b.addEventListener('click',() => {
  intent = b.dataset.action;
  $('hint').textContent = 'Manual selection. Check the call before submitting.';
  preview();
});
$('report').addEventListener('change',preview);
$('prompt').addEventListener('input',() => {
  intent = null;
  $('hint').textContent = 'Choose Suggest or select an action manually.';
  preview();
});
$('suggest').addEventListener('click',async () => {
  const prompt = $('prompt').value.trim();
  if (!prompt) { $('prompt').focus(); return; }
  $('suggest').disabled = true;
  choices.forEach(b=>b.disabled=true);
  intent = null;
  preview();
  try {
    const result = await request('suggest',{prompt,report_id:$('report').value});
    if (prompt !== $('prompt').value.trim()) return;
    intent = result.intent;
    $('hint').textContent = intent ? 'Model suggestion only. Check the tool and destination below.' :
                                      'No clear match. Choose the intended tool manually.';
  } catch (err) { problem(err); }
  finally {
    $('suggest').disabled = false;
    choices.forEach(b=>b.disabled=false);
    preview();
  }
});
$('prompt').addEventListener('keydown',e => { if (e.key === 'Enter') $('suggest').click(); });
for (const tab of ['audit','outbox']) $('tab-'+tab).addEventListener('click',()=>{mode=tab;showHistory();});
$('export').addEventListener('click',()=>{
  if (!state) return;
  const records = mode === 'audit' ? state.events : state.outbox;
  const url = URL.createObjectURL(new Blob([JSON.stringify(records,null,2)],{type:'application/json'}));
  const a = document.createElement('a');
  a.href = url;
  a.download = 'kaaval-' + mode + '.json';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
});
preview();
refresh();
setInterval(()=>{ if (!document.hidden && !busy && token) refresh(); },3500);
