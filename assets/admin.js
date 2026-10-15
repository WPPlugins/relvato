/*
 * Relvato plugin: the script of its admin pages (Dashboard, Settings, MCP connector), enqueued only there.
 * Each part looks for its own elements and does nothing on a page without them. Nothing is sent anywhere except
 * the Dashboard's own admin-ajax status checks (relvato_checks_status, and relvato_onboarding_status while Relvato
 * learns a newly connected site — each with the nonce the page carries).
 * Its words come translated from PHP (window.relvatoAdminText, see enqueue_admin_assets); English is the fallback.
 */
// Dashboard → Monitors: pending buttons, the one Save (unsaved-change count + leave warning), and polling while monitors run.
(function () {
	var panel = document.getElementById('rv-panel-journeys');
	if (!panel) return;
	var T = window.relvatoAdminText || {};
	// Every button shows it's working the moment it's pressed (the page then reloads with the result).
	panel.querySelectorAll('form').forEach(function (f) {
		f.addEventListener('submit', function () {
			var b = f.querySelector('button[type="submit"]');
			if (!b) return;
			setTimeout(function () { b.disabled = true; }, 0);
			b.setAttribute('aria-busy', 'true');
			if (b.getAttribute('data-pending')) b.innerHTML = b.getAttribute('data-pending');
		});
	});
	// The one Save: count what differs from the page as loaded, enable Save only then, and warn before leaving.
	var save = document.getElementById('rv-jr-save');
	var dirty = 0;
	if (save) {
		var fields = document.querySelectorAll('[form="rv-jr-save"][data-rv-cur]');
		var btn = save.querySelector('button[type="submit"]');
		var note = save.querySelector('.rv-jr-dirty');
		var idle = note ? note.textContent : '';
		var recount = function () {
			dirty = 0;
			fields.forEach(function (el) {
				var v = el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value;
				var changed = v !== el.getAttribute('data-rv-cur');
				if (changed) dirty++;
				el.setAttribute('data-rv-changed', changed ? '1' : '0');
				if (el.type === 'checkbox') { var t = el.parentNode.querySelector('.rv-switch-tx'); if (t) t.textContent = el.checked ? (T.on || 'On') : (T.off || 'Off'); }
			});
			// A row with any unsaved change is marked, so you can see what Save will send.
			document.querySelectorAll('#rv-panel-journeys .rv-jr-row').forEach(function (row) {
				row.classList.toggle('rv-jr-changed', !!row.querySelector('[data-rv-changed="1"]'));
			});
			if (btn) btn.disabled = dirty === 0;
			if (note) note.textContent = dirty ? (dirty === 1 ? (T.unsavedOne || '1 unsaved change') : (T.unsavedMany || '%d unsaved changes').replace('%d', dirty)) : idle;
			save.classList.toggle('rv-jr-dirtybar', dirty > 0);
		};
		fields.forEach(function (el) { el.addEventListener('change', recount); });
		recount();
		var leaving = false;
		save.addEventListener('submit', function () { leaving = true; });
		window.addEventListener('beforeunload', function (e) { if (dirty && !leaving) { e.preventDefault(); e.returnValue = ''; } });
	}
	// While checks run, ask which are still busy; reload once one has finished so its result shows.
	var busy = [];
	panel.querySelectorAll('[data-busy="1"]').forEach(function (r) { busy.push(r.getAttribute('data-rv-check')); });
	if (!busy.length || typeof window.ajaxurl !== 'string') return;
	var tries = 0;
	var url = window.ajaxurl + '?action=relvato_checks_status&_ajax_nonce=' + encodeURIComponent(panel.getAttribute('data-rv-status-nonce') || '');
	function poll() {
		tries++;
		fetch(url, { credentials: 'same-origin' })
			.then(function (r) { return r.json(); })
			.then(function (j) {
				// The header's queue line (1.73.0): how many runs are waiting and about how long until they're through.
				var q = document.querySelector('[data-rv-queue]');
				if (q && j && j.success && j.data && j.data.queue) {
					var c = j.data.queue.count || 0;
					var t = q.querySelector('[data-rv-queue-text]');
					if (t && c > 0) t.textContent = (q.getAttribute('data-tpl') || '%1$s · %2$s').replace('%1$s', String(c)).replace('%2$s', String(Math.max(1, j.data.queue.minutes || 1)));
					q.hidden = c <= 0;
				}
				if (j && j.success && busy.some(function (id) { return !!(j.data && j.data.busy) && j.data.busy[id] === false; })) { window.location.reload(); return 'done'; }
			})
			.catch(function () {})
			.then(function (d) { if (d !== 'done' && tries < 60) setTimeout(poll, 10000); });
	}
	setTimeout(poll, 10000);
})();

// Dashboard: collapsible sections remembered per row, the tab menu (click, keys), Overview cards that open their group.
(function () {
	var list = document.querySelector('.rv-nav');
	if (!list) return;
	// Collapsible section rows: closed by default, the choice remembered per row (like the app).
	document.querySelectorAll('details[data-rv-cs]').forEach(function (d) {
		var k = 'relvato:wp-section:' + d.getAttribute('data-rv-cs');
		try { var v = localStorage.getItem(k); if (v === '1') d.open = true; else if (v === '0') d.open = false; } catch (e) {}
		d.addEventListener('toggle', function () { try { localStorage.setItem(k, d.open ? '1' : '0'); } catch (e) {} });
	});
	var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
	function select(tab, focus) {
		tabs.forEach(function (t) {
			var on = t === tab;
			t.setAttribute('aria-selected', on ? 'true' : 'false');
			t.setAttribute('tabindex', on ? '0' : '-1');
			var p = document.getElementById(t.getAttribute('aria-controls'));
			if (p) p.hidden = !on;
		});
		try { history.replaceState(null, '', tab.href); } catch (e) {}
		if (focus) tab.focus();
	}
	list.addEventListener('click', function (e) {
		var t = e.target.closest('[role="tab"]');
		if (!t || e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
		e.preventDefault();
		select(t);
	});
	// The Overview's group cards open their group, like the menu.
	document.querySelectorAll('[data-rv-go]').forEach(function (card) {
		card.addEventListener('click', function (e) {
			if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
			var t = list.querySelector('[data-rv="' + card.getAttribute('data-rv-go') + '"]');
			if (!t) return;
			e.preventDefault();
			select(t);
			window.scrollTo(0, 0);
		});
	});
	list.addEventListener('keydown', function (e) {
		var dir = e.key === 'ArrowDown' || e.key === 'ArrowRight' ? 1 : e.key === 'ArrowUp' || e.key === 'ArrowLeft' ? -1 : 0;
		var i = tabs.indexOf(document.activeElement);
		if (!dir || i < 0) return;
		e.preventDefault();
		select(tabs[(i + dir + tabs.length) % tabs.length], true);
	});
})();

// MCP connector: copy buttons.
(function () {
	var T = window.relvatoAdminText || {};
	document.querySelectorAll('[data-rv-copy]').forEach(function (b) {
		b.addEventListener('click', function () {
			var el = document.getElementById(b.getAttribute('data-rv-copy'));
			if (!el || !navigator.clipboard) return;
			navigator.clipboard.writeText(el.textContent).then(function () {
				b.textContent = T.copied || 'Copied \u2713';
				setTimeout(function () { b.textContent = T.copy || 'Copy'; }, 2000);
			}, function () {});
		});
	});
})();

// Settings: the warning shown while change events are off.
( function () {
	var cb = document.getElementById( 'relvato_enabled' );
	var warn = document.getElementById( 'relvato_enabled_warn' );
	if ( cb && warn ) {
		cb.addEventListener( 'change', function () {
			warn.style.display = cb.checked ? 'none' : '';
		} );
	}
} )();

// Onboarding (1.59.0): the live plan as goals are ticked, the time fields only for daily / weekly, the pending
// "Turn on…" button, and — while Relvato is still learning the site — a reload once it's done (this site's own
// admin-ajax, every 10 s, at most 18 times; then one reload, which shows "taking longer" with a way past it).
(function () {
	var goalsForm = document.querySelector('[data-rv-ob-goals]');
	var plan = document.querySelector('[data-rv-ob-plan]');
	if (goalsForm && plan) {
		var next = goalsForm.querySelector('[data-rv-ob-next]');
		var why = goalsForm.querySelector('[data-rv-ob-why]');
		var empty = plan.querySelector('[data-rv-ob-empty]');
		var runs = plan.querySelector('[data-rv-ob-runs]');
		var bar = plan.querySelector('[data-rv-ob-bar]');
		var quota = parseInt(plan.getAttribute('data-quota'), 10) || 0;
		var fmt = function (n) {
			try { return n.toLocaleString(document.documentElement.lang || undefined); } catch (e) { return String(n); }
		};
		var update = function () {
			var chosen = {};
			goalsForm.querySelectorAll('input[name="rv_goals[]"]').forEach(function (c) {
				if (c.checked) chosen[c.value] = true;
				var l = c.closest('.rv-ob-goal');
				if (l) l.classList.toggle('on', c.checked);
			});
			var any = Object.keys(chosen).length > 0;
			var keys = {};
			plan.querySelectorAll('.rv-ob-pg').forEach(function (g) {
				var id = g.getAttribute('data-rv-plan-goal');
				var show = !id || !!chosen[id];
				if (id) g.hidden = !show;
				if (show) {
					g.querySelectorAll('[data-status="add"]').forEach(function (i) { keys[i.getAttribute('data-key')] = true; });
				}
			});
			var n = Object.keys(keys).length;
			if (empty) empty.hidden = any;
			if (runs) runs.textContent = (runs.getAttribute('data-tpl') || '%1$s / %2$s').replace('%1$s', fmt(n)).replace('%2$s', fmt(quota));
			if (bar) bar.style.width = (quota ? Math.min(100, Math.round((n / quota) * 100)) : 0) + '%';
			if (next) next.disabled = !any;
			if (why) why.hidden = any;
		};
		goalsForm.addEventListener('change', update);
		update();
	}
	var when = document.querySelector('[data-rv-ob-when]');
	if (when) {
		var time = when.querySelector('[data-rv-ob-time]');
		var dow = time ? time.querySelector('select[name="dow"]') : null;
		var sync = function () {
			var c = when.querySelector('input[name="schedule"]:checked');
			var v = c ? c.value : 'off';
			if (time) time.hidden = !(v === 'daily' || v === 'weekly');
			if (dow && dow.closest('label')) dow.closest('label').hidden = v !== 'weekly';
		};
		when.addEventListener('change', sync);
		sync();
		when.addEventListener('submit', function () {
			var b = when.querySelector('button[type="submit"]');
			if (!b) return;
			setTimeout(function () { b.disabled = true; }, 0);
			b.setAttribute('aria-busy', 'true');
			if (b.getAttribute('data-pending')) b.textContent = b.getAttribute('data-pending');
		});
	}
	// Setup → "Connect your search accounts" (1.72.0): the sign-in happens in Relvato's tab; when this tab gets focus
	// back, ask which accounts are connected and say so — in place, so the choices on this screen aren't reset.
	var search = document.querySelector('[data-rv-ob-search]');
	if (search && window.fetch && window.ajaxurl) {
		var status = search.querySelector('[data-rv-ob-search-status]');
		var opened = false;
		var link = search.querySelector('[data-rv-ob-search-link]');
		if (link) link.addEventListener('click', function () { opened = true; });
		var refresh = function () {
			if (!opened || !status || document.visibilityState === 'hidden') return;
			var body = new URLSearchParams();
			body.append('action', 'relvato_onboarding_status');
			body.append('_ajax_nonce', search.getAttribute('data-rv-ob-nonce') || '');
			fetch(window.ajaxurl, { method: 'POST', credentials: 'same-origin', body: body })
				.then(function (r) { return r.json(); })
				.then(function (j) {
					var names = j && j.success && j.data && j.data.search ? j.data.search : [];
					if (!names.length) return;
					status.textContent = (status.getAttribute('data-tpl') || '%s').replace('%s', names.join(' ' + (status.getAttribute('data-and') || 'and') + ' '));
					status.hidden = false;
				})
				.catch(function () {});
		};
		document.addEventListener('visibilitychange', refresh);
		window.addEventListener('focus', refresh);
	}
	var learn = document.querySelector('[data-rv-learning]');
	if (learn && window.fetch && window.ajaxurl) {
		var nonce = learn.getAttribute('data-rv-ob-nonce');
		var tries = 0;
		var ask = function () {
			tries++;
			var body = new URLSearchParams();
			body.append('action', 'relvato_onboarding_status');
			body.append('_ajax_nonce', nonce);
			fetch(window.ajaxurl, { method: 'POST', credentials: 'same-origin', body: body })
				.then(function (r) { return r.json(); })
				.then(function (j) {
					if (j && j.success && j.data && !j.data.learning) { window.location.reload(); return; }
					if (tries < 18) setTimeout(ask, 10000); else window.location.reload();
				})
				.catch(function () { if (tries < 18) setTimeout(ask, 10000); });
		};
		setTimeout(ask, 8000);
	}
})();
