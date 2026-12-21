import { createClient } from '@supabase/supabase-js';
import crypto from 'node:crypto';

const E = process.env, opt = { auth: { persistSession: false } };
const client = key => createClient(E.SUPABASE_URL, key, opt);
const q = async p => { const { data, error } = await p; if (error) throw error; return data; };
const fail = (msg, status = 400) => { throw Object.assign(new Error(msg), { status }); };
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const sign = s => crypto.createHmac('sha256', E.SESSION_SECRET).update(s).digest('base64url');
const text = (v, max, name) => { v = String(v ?? '').trim(); if (!v || v.length > max) fail(`${name} must be 1 to ${max} characters.`); return v; };

function setCookie(res, data, days) {
  const p = data ? Buffer.from(JSON.stringify({ ...data, exp: Date.now() + days * 864e5 })).toString('base64url') : '';
  res.setHeader('Set-Cookie', `dear=${p && p + '.' + sign(p)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${data ? days * 86400 : 0}`);
}
function session(req) {
  const [p, s] = (req.headers.cookie?.match(/(?:^|; )dear=([^;]+)/)?.[1] || '').split('.');
  if (!p || !s || s.length !== sign(p).length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(sign(p)))) return null;
  const d = JSON.parse(Buffer.from(p, 'base64url'));
  return d.exp > Date.now() ? d : null;
}
function newCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const part = () => Array.from({ length: 4 }, () => A[crypto.randomInt(32)]).join('');
  return `DEAR-${part()}-${part()}-${part()}`;
}
const clean = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  try {
    if (req.method !== 'POST' || !req.headers['content-type']?.includes('application/json')) fail('Not allowed.', 405);
    if (!E.SESSION_SECRET || E.SESSION_SECRET.length < 32) fail('SESSION_SECRET must be at least 32 characters.', 500);
    const db = client(E.SUPABASE_SERVICE_ROLE_KEY), b = req.body || {}, a = b.a;
    const ip = req.headers['x-real-ip'] || 'unknown';
    const limit = async (k, n, secs) => { if (!await q(db.rpc('hit', { k, max_hits: n, secs }))) fail('Too many tries. Please wait and try again.', 429); };
    const ok = d => res.status(200).json(d || { ok: true });

    if (a === 'logout') { setCookie(res, null); return ok(); }
    if (a === 'enter') {
      await limit('code:' + ip, 8, 900);
      const inv = await q(db.from('invitations').select('id,recipient_id,status').eq('code_hash', hash(clean(b.code))).maybeSingle());
      if (!inv) fail('That code doesn’t match any letter. Check it and try again.');
      if (inv.status !== 'active') fail('This code is no longer active.');
      setCookie(res, { r: 'u', id: inv.recipient_id, inv: inv.id }, 90); return ok();
    }
    if (a === 'login') {
      await limit('login:' + ip, 5, 900);
      if (b.user !== 'admin') fail('Wrong username or password.', 401);
      const admin = await q(db.from('profiles').select('id').eq('role', 'admin').limit(1).single());
      const { user } = await q(db.auth.admin.getUserById(admin.id));
      const { error } = await client(E.SUPABASE_ANON_KEY).auth.signInWithPassword({ email: user.email, password: String(b.password) });
      if (error) fail('Wrong username or password.', 401);
      setCookie(res, { r: 'a', id: admin.id }, 0.5); return ok();
    }

    const me = session(req);
    if (a === 'me' && !me) return ok({ role: null });
    if (!me) fail('Please sign in again.', 401);

    if (me.r === 'u') {
      const inv = await q(db.from('invitations').select('status').eq('id', me.inv).maybeSingle());
      if (inv?.status !== 'active') { setCookie(res, null); fail('This code is no longer active.', 401); }
      const rid = me.id;
      if (a === 'me') {
        const user = await q(db.from('recipients').select('initials,username,avatar').eq('id', rid).single());
        const letters = await q(db.from('letters').select('id,title,body,signature,created_at').eq('recipient_id', rid).eq('published', true).order('created_at'));
        const messages = await q(db.from('messages').select('*').eq('recipient_id', rid).order('created_at'));
        return ok({ role: 'u', user, letters, messages });
      }
      if (a === 'profile') {
        const username = String(b.username || '').trim();
        if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) fail('Use 3 to 20 letters, numbers or underscores.');
        const { error } = await db.from('recipients').update({ username, avatar: text(b.avatar, 8, 'Avatar') }).eq('id', rid);
        if (error) fail(error.code === '23505' ? 'That name is taken.' : 'Could not save.');
        return ok();
      }
      if (a === 'send') {
        const body = text(b.body, 4000, 'Message');
        await limit('msg:' + rid, 30, 86400);
        let letter_id = null;
        if (b.letter_id) letter_id = (await q(db.from('letters').select('id').eq('id', b.letter_id).eq('recipient_id', rid).eq('published', true).single())).id;
        await q(db.from('messages').insert({ recipient_id: rid, letter_id, body, from_admin: false }));
        return ok();
      }
      if (a === 'read') { await q(db.from('messages').update({ read: true }).eq('recipient_id', rid).eq('from_admin', true)); return ok(); }
      fail('Not allowed.', 403);
    }

    if (me.r !== 'a') fail('Not allowed.', 403);
    const prof = await q(db.from('profiles').select('must_change_password').eq('id', me.id).eq('role', 'admin').single());
    if (a === 'password') {
      const password = String(b.password || '');
      if (password.length < 10) fail('Use at least 10 characters.');
      await q(db.auth.admin.updateUserById(me.id, { password }));
      await q(db.from('profiles').update({ must_change_password: false }).eq('id', me.id));
      return ok();
    }
    if (prof.must_change_password) return a === 'me' ? ok({ role: 'a', mustChange: true }) : fail('Change your password first.', 403);
    if (a === 'me') {
      const people = await q(db.from('recipients').select('*,invitations(status),messages(read,from_admin)').order('created_at'));
      return ok({ role: 'a', people });
    }
    const issue = async recipient_id => {
      const code = newCode();
      await q(db.from('invitations').update({ status: 'revoked' }).eq('recipient_id', recipient_id));
      await q(db.from('invitations').insert({ recipient_id, code_hash: hash(clean(code)) }));
      return ok({ code, id: recipient_id });
    };
    if (a === 'create') return issue((await q(db.from('recipients').insert({ initials: text(b.initials, 12, 'Initials') }).select('id').single())).id);
    if (a === 'code') return issue(b.id);
    if (a === 'revoke') { await q(db.from('invitations').update({ status: 'revoked' }).eq('recipient_id', b.id)); return ok(); }
    if (a === 'person') {
      const letters = await q(db.from('letters').select('*').eq('recipient_id', b.id).order('created_at'));
      const messages = await q(db.from('messages').select('*').eq('recipient_id', b.id).order('created_at'));
      await q(db.from('messages').update({ read: true }).eq('recipient_id', b.id).eq('from_admin', false));
      return ok({ letters, messages });
    }
    if (a === 'save') {
      const row = { recipient_id: b.id, title: text(b.title, 120, 'Title'), body: text(b.body, 20000, 'Letter'), signature: String(b.signature || '').slice(0, 60), published: !!b.published };
      await q(b.letter_id ? db.from('letters').update(row).eq('id', b.letter_id) : db.from('letters').insert(row)); return ok();
    }
    if (a === 'delete') { await q(db.from('letters').delete().eq('id', b.letter_id)); return ok(); }
    if (a === 'remove') { await q(db.from('recipients').delete().eq('id', b.id)); return ok(); }
    if (a === 'reply') { await q(db.from('messages').insert({ recipient_id: b.id, body: text(b.body, 4000, 'Reply'), from_admin: true })); return ok(); }
    fail('Unknown action.');
  } catch (e) {
    if (!e.status) console.error(e);
    res.status(e.status || 500).json({ error: e.status ? e.message : 'Something went wrong. Please try again.' });
  }
}
