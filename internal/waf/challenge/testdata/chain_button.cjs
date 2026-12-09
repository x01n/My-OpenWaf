const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const submissions = [];

/** Minimal DOM surface; event dispatch uses Node's real EventTarget. */
class Element extends EventTarget {
  constructor(tagName) {
    super();
    this.tagName = tagName;
    this.children = [];
    this.style = {};
    this.value = '';
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  insertBefore(child, reference) {
    const index = this.children.indexOf(reference);
    assert.notEqual(index, -1);
    child.parentNode = this;
    this.children.splice(index, 0, child);
  }
  set innerHTML(value) {
    assert.equal(value, '');
    this.children = [];
  }
  setAttribute(name, value) {
    this[name === 'class' ? 'className' : name] = value;
  }
  getBoundingClientRect() {
    return { left: 0, top: 0, width: 300, height: 200 };
  }
  submit() {
    assert.equal(this.tagName, 'form');
    assert.equal(this.parentNode, document.body);
    const fields = {};
    for (const child of this.children) {
      assert.equal(child.type, 'hidden');
      assert.equal(fields[child.name], undefined);
      fields[child.name] = child.value;
    }
    submissions.push({ method: this.method, action: this.action, fields });
  }
}

const document = new EventTarget();
document.body = new Element('body');
document.createElement = tag => new Element(tag);
const descendants = node => [node, ...node.children.flatMap(descendants)];
document.getElementById = id => descendants(document.body).find(node => node.id === id) || null;
document.querySelectorAll = selector => descendants(document.body).filter(node => '.' + node.className === selector);

const context = { document };
context.window = context;
vm.createContext(context);

const body = input.html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
assert.ok(body, 'rendered chain page must have a body');
const stack = [document.body];
for (const tag of body[1].replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '').matchAll(/<\/?([a-z][\w-]*)\b([^>]*)>/gi)) {
  if (tag[0].startsWith('</')) {
    stack.pop();
    continue;
  }
  const node = new Element(tag[1]);
  for (const attr of tag[2].matchAll(/([\w-]+)="([^"]*)"/g)) {
    if (attr[1] === 'style') continue;
    const value = attr[2].replace(/&quot;|&#34;|&#39;|&amp;|&lt;|&gt;/g, entity => ({
      '&quot;': '"', '&#34;': '"', '&#39;': "'", '&amp;': '&', '&lt;': '<', '&gt;': '>',
    })[entity]);
    if (attr[1] === 'onclick') {
      const handler = vm.runInContext('(function(event){' + value + '\n})', context);
      node.addEventListener('click', handler);
    } else {
      node.setAttribute(attr[1], value);
    }
  }
  stack[stack.length - 1].appendChild(node);
  if (!/^(input|img|br|hr|meta|link)$/i.test(tag[1])) stack.push(node);
}

let decryptCalls = 0;
let encryptCalls = 0;
let failEncryption = false;
const wasm = () => Promise.resolve();
wasm.gm_decrypt_challenge_data = (data, key) => {
  decryptCalls++;
  assert.equal(data, document.getElementById('cap-data').value);
  assert.equal(key, input.key);
  return JSON.stringify(input.payload);
};
wasm.gm_encrypt_challenge_answer = (plain, key) => {
  encryptCalls++;
  assert.equal(plain, input.plain);
  assert.equal(key, input.key);
  return failEncryption ? '' : input.ciphertext;
};
context.wasm_bindgen = wasm;

const scripts = [...input.html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
assert.equal(scripts.length, 1);
vm.runInContext(scripts[0][1], context, { timeout: 1000, filename: 'chain.html' });

const flush = () => new Promise(setImmediate);
const event = (type, fields = {}) => Object.assign(new Event(type), fields);

async function main() {
  await flush();
  assert.equal(decryptCalls, 1);
  assert.notEqual(document.getElementById('captcha-error').style.display, 'block');
  assert.equal(document.getElementById('st'), null);
  const button = descendants(document.body).find(node => node.tagName === 'button' && node.className === 'btn');
  assert.ok(button, 'use the button from the rendered template');
  const answer = document.getElementById('cap-answer-plain');
  if (answer) {
    answer.value = '  ' + input.plain + '  ';
  } else if (input.payload.type === 'click') {
    const point = JSON.parse(input.plain)[0];
    document.getElementById('cap-img').dispatchEvent(event('click', { clientX: point.x, clientY: point.y }));
  } else {
    const range = document.getElementById(input.payload.type === 'slide' ? 'slide-range' : 'rotate-range');
    const plain = JSON.parse(input.plain);
    range.value = String(plain.x === undefined ? plain.angle : plain.x);
    range.dispatchEvent(event('input'));
  }
  const click = () => button.dispatchEvent(event('click'));
  let submit = click;
  if (input.mode === 'enter') {
    document.activeElement = answer;
    submit = () => document.dispatchEvent(event('keypress', { key: 'Enter' }));
  }
  if (input.mode === 'empty') answer.value = '  ';
  if (input.mode === 'encryption_failure') failEncryption = true;
  if (input.mode === 'wasm_failure') context.__owaf_wasm_ready = Promise.reject(new Error('WASM unavailable'));
  submit();
  await flush();
  if (['empty', 'encryption_failure', 'wasm_failure'].includes(input.mode)) {
    assert.equal(submissions.length, 0, 'client failure must not submit a form');
    assert.equal(encryptCalls, input.mode === 'encryption_failure' ? 1 : 0);
    answer.value = input.plain;
    failEncryption = false;
    context.__owaf_wasm_ready = Promise.resolve();
    click();
    await flush();
  }
  assert.equal(submissions.length, 1, 'the actual submit event must create exactly one form');
  assert.equal(encryptCalls, input.mode === 'encryption_failure' ? 2 : 1);
  submit();
  await flush();
  assert.equal(submissions.length, 1, 'an already submitted challenge must not submit again');
  for (const name of ['go', 'currentPlain', 'submitting', 'KEYHEX', 'DATA']) {
    assert.equal(context[name], undefined, name + ' must stay inside the closure');
  }
  process.stdout.write(JSON.stringify(submissions[0]));
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
