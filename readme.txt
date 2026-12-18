=== Relvato — Continuous Monitoring ===
Contributors: relvato
Tags: monitoring, woocommerce, uptime, security, performance
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
WC requires at least: 8.0
WC tested up to: 11.3
Stable tag: 1.80.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

After every WordPress, plugin, theme or WooCommerce update, Relvato automatically re-tests key pages, checkout, forms, security and speed.

== Description ==

[Relvato](https://www.relvato.com) is a website monitoring platform. It runs monitors against your site in a real browser: checkout, logins, sign-ups, contact forms, page speed, search visibility and security. This plugin connects your WordPress site to your Relvato account, so the monitors run again the moment something changes, and can see what a monitor running from outside can't.

https://www.youtube.com/watch?v=D6GfiDeb8nw

What the plugin adds:

* **Runs after every change (Pro and up).** A plugin, theme, WordPress or WooCommerce update tells Relvato to re-run the monitors that change can affect, so a broken checkout is caught minutes after the update, not days later. On the free plan you start the runs yourself, from WordPress or the Relvato app, or run them weekly.
* **Monitors that need to be inside.** Logged-in checkout and account pages through a dedicated test customer, test orders that never touch your stock, stay out of your analytics and ad platforms (and move themselves to the Trash), form tests that don't email your team, WooCommerce health, backups, Site Health, PHP errors and failed emails.
* **Security from the inside.** File integrity against WordPress.org checksums, signs of a hack in themes, uploads and options, new administrators, leftover backup files, and hardening you can switch on and off.
* **Fixes you apply.** When a run proposes a fix (rolling back a plugin update, turning search indexing back on, clearing a cache…), it appears under "Relvato suggests" in WordPress → Relvato, and an administrator applies it there with one click. Relvato then re-runs its monitors to verify it, and every fix can be undone. Relvato never applies a fix or changes a plugin on its own.
* **AI assistants.** On WordPress 6.9+, Relvato's abilities (site status, monitors, the brief for fixing a failure) are available to AI assistants through the WordPress Abilities API, for administrators only.

The plugin needs a Relvato account; there is a free plan ([plans](https://www.relvato.com/pricing)). Nothing is sent to Relvato until you connect the plugin. Every request between your site and Relvato is signed with your site's own secret.

Five features are off until you turn them on in **Relvato → Settings**: the activity log (sign-ins, key changes, PHP errors and failed emails), the test login, form tests, real-user Web Vitals and the outside-services map. When you set up monitoring in the plugin, its last step lists the ones your chosen monitors need, with what each does: test login and form tests are ticked, the activity log and real-user Web Vitals are not, and only the ticked ones go on with the monitors. A monitor that needs one that's off tells you which, in Relvato, instead of running.

== Installation ==

1. Install and activate the plugin.
2. In WordPress, open **Relvato → Settings** and click **Connect with Relvato**. Sign up or sign in (free, no card), confirm the site, and you come straight back to WordPress, connected.
3. Or, if you already have a connect token from the Relvato app (the site's Settings → Connection), paste it on the same page and save.

== Frequently Asked Questions ==

= Is Relvato free? What does the free plan include? =

Yes, and it stays free: one site, 100 runs a month and every monitor except custom monitors and AI-feature monitors, with no card. On the free plan you start the runs, from WordPress or the Relvato app, or schedule them weekly. The free plan emails you each time a monitor starts failing. Paid plans re-run the monitors by themselves after every update, add daily and faster schedules and Slack, Teams and Discord alerts, and cover more sites. See https://www.relvato.com/pricing.

= Does Relvato need my password or my customers' passwords? =

Never yours or your customers'. For logged-in monitors the plugin signs Relvato's browser in as a dedicated test customer it creates (never an administrator), using a short-lived signed token. To test the real login form, Relvato asks the plugin for that test customer's login: the plugin sets a new random password on that one account each time and returns it with the username, over the signed connection. This only happens while **Test login** is on in the plugin's settings.

= Will monitors change my stock or create real orders? =

A checkout monitor set to "Full order" places a real test order — that's how it proves your checkout works. The plugin marks it (order meta `_relvato_test`), doesn't reduce stock for it, doesn't email you about it, and moves it to the Trash a few minutes later. Monitors that stop before "Place order" create no order at all. Turning off "Protect stock & auto-remove" in the plugin's settings keeps test orders (and their stock change) instead of removing them. So that stores taking only cards can be tested too, the plugin creates a 100% discount coupon that works only inside Relvato's signed test requests, never for a shopper; it is deleted when you deactivate the plugin.

= Will test orders show up in Google Analytics, Google Ads or Meta? =

No. The plugin switches off the purchase event for test orders in Pixel Manager for WooCommerce (browser, conversion recovery and server-side), Google for WooCommerce, Google Analytics for WooCommerce, Site Kit, GTM4WP, Facebook for WooCommerce (pixel and Conversions API), PixelYourSite, Pinterest for WooCommerce and TikTok. Relvato's test browser also refuses analytics consent and blocks the ad and analytics collection addresses while it places the order. On WooCommerce 10.7 and later, test orders are also kept out of WooCommerce Analytics. For your own reports and conversion uploads, skip orders for which `relvato_is_test_order( $order )` returns true.

= Can Relvato change my site? =

Not on its own. Relvato suggests changes; an administrator applies each one in WordPress → Relvato, where the plugin makes it from a fixed list of reversible actions built into the plugin: for example rolling a plugin back to the version before an update, updating or switching off a vulnerable plugin, or turning search indexing back on. Each needs the matching WordPress permission (for example "update plugins"). No request from Relvato's service can install, update, activate or remove a plugin or theme, or change your settings or code. What it can ask for is limited to Relvato's own test data: while Test login is on, the dedicated test customer (the plugin creates that one account, never an administrator, signs Relvato's browser in as it, sets its password and sends its lost-password email to the Relvato inbox); the test orders, form entries and test emails its monitors make, and removing them. The plugin never runs code it receives, and every applied fix can be undone there.

= Does the plugin change WordPress updates? =

Only when you ask it to. After you roll a plugin back, Relvato holds the version you left, so WordPress doesn't put it straight back: automatic updates skip it and installing it is refused until you release the hold ("Release the hold" on that plugin's row on the Plugins screen). While quarantine mode is on after a hack, an administrator can tick "Pause plugin and theme auto-updates" in WordPress → Relvato. Nothing else about WordPress's updates is changed.

= Does the plugin change how my forms handle spam? =

Only for Relvato's own test submissions, and only while **Form tests** is on: for a submission carrying Relvato's marker in a request signed with your site's secret, the form plugin's CAPTCHA check and Akismet are skipped through the form plugin's own filters, its notification goes to your site's Relvato inbox instead of your team, and the test entry is deleted afterwards. Every other submission is handled exactly as before.

= What does security hardening change? =

Nothing until you switch an item on in Relvato, and each can be switched off again: XML-RPC off (not while Jetpack is active), the public user list and username lookups by number hidden, the WordPress version tag and the X-Powered-By header removed, the theme and plugin file editor turned off (the same as DISALLOW_FILE_EDIT; a value already set in wp-config.php wins), a few safe security headers added where the site sends none, and an empty index.php added to the uploads folders.

= Does the plugin keep backups? =

Only of plugins that aren't from WordPress.org, and only once the site is connected. When one of those updates, the plugin first zips the version being replaced into wp-content/relvato-backups (closed to web visitors), so Relvato can roll the update back if it breaks the site; WordPress.org plugins are rolled back from WordPress.org instead. It keeps the two newest backups per plugin, for up to 60 days.

= What happens when I remove the plugin? =

Deactivating stops all communication with Relvato. Deleting the plugin also removes its settings, the test customer and Relvato's plugin backups.

== Screenshots ==

1. Once connected, Relvato can monitor your critical site flows, SEO / AEO readiness, site security, performance, domain, legal pages or accessibility.
2. Choose when your monitors run: on a schedule, and again automatically after WordPress, theme or plugin updates.
3. The Relvato dashboard in WordPress: every monitoring group at a glance — what passes, and what needs a look.
4. Relvato suggests safe, reversible fixes. You apply each one in WordPress with one click, switch it back off any time, and Relvato re-runs its monitors to confirm.
5. Performance in WordPress: lab Core Web Vitals against Google's "good" limits on one radar, with the biggest wins to fix first.
6. Legal compliance: Relvato checks for a privacy policy, terms and an accessibility statement, and flags cookie consent and tracking problems — with a suggested fix for each.
7. Every run in WordPress: what ran, what it found, and when — with the full details one click away in Relvato.
8. The Relvato app: each site at a glance — monitors passing, what's ready to run, results over time and every run, for all your sites in one place.

== External services ==

This plugin connects your site to Relvato, a website monitoring service run by Relvato ([terms](https://www.relvato.com/terms), [privacy policy](https://www.relvato.com/privacy)). Nothing below happens until you connect the site, by clicking "Connect with Relvato" or pasting your connect token.

**Relvato (app.relvato.com).** Used to run your monitors and show their results.

* When you click **Connect with Relvato**, your browser goes to app.relvato.com with your site's address, the way back to your WordPress admin, a one-time check value, the active theme and the well-known plugins it runs, by name (for example WooCommerce, Yoast SEO, Wordfence, WP Rocket, Elementor), so you can sign in and confirm the site. When you come back, the plugin sends a one-time code, the matching secret and your site's address to app.relvato.com to receive your connect token.

* When something changes on the site, the plugin sends a signed event about the change: plugin, theme, WordPress and WooCommerce updates, activations and theme switches; new administrators and role changes; and, while quarantine mode is on after a hack, new scheduled tasks and uploaded executable files. Each event names the WordPress user who made the change.
* While the **activity log** is on (off until you turn it on): administrator and editor logins (with the login name, role and the first part of the IP address) and counts of failed logins (never the usernames tried); changes to key settings (site address, registration, search visibility); edits made in the theme and plugin file editors; application passwords created or deleted; deleted administrators; and new PHP fatal errors and failed emails (the recipient's domain only). With it on, the plugin also keeps when each administrator, editor and author last signed in (on the site). The security review of accounts below includes administrators' times, and the editors and authors nobody has signed in as for 90 days (only those), so Relvato can point out accounts nobody uses; switching the activity log off deletes those times. Authors' sign-ins are never sent as events.
* While the **outside-services map** is on (off until you turn it on): for each server-side request a plugin or theme makes to another server, the plugin's or theme's folder name and the host name it called (never the full address, what was sent or what came back), with the day it was first and last seen. Kept in your site's options and read by Relvato's Exposure scan; switching it off deletes it.
* Every six hours the plugin sends its version, which well-known plugins are active, by name (for example Yoast SEO, Wordfence, WP Rocket, WooCommerce, a form or caching plugin), the active theme, the search visibility setting, whether its REST routes can be reached (and if not, which plugin blocks them) and which of the features above are on.
* When you open the Relvato pages in WordPress, the plugin fetches your monitors' status and Relvato's suggestions, and sends the actions you start there (such as running a monitor).
* When an administrator applies a suggestion there, the plugin first asks app.relvato.com to start a plugin update or deactivation (so Relvato can verify it), then reports what was applied: which suggestion, whether it worked (and WordPress's error if not), the hardening settings now on, and the WordPress user who applied it. A quarantine's auto-update pause, a released update hold and an undo are reported the same way.
* Before every plugin update, whoever runs it, the plugin notes the layout of the database: each table's columns (as a short fingerprint) and the settings that record a database version, such as gf_db_version. It keeps the last 8 in your site's options, for at most 60 days, and never sends them. If an update then changed that layout, the Undo for it becomes a plan for an administrator, and the plugin tells app.relvato.com so once, with counts only: how many tables and version settings changed, and how many orders and new accounts arrived since. Never a table's name or contents.
* Relvato's monitors call the plugin's own REST routes, signed with your site's secret, to read results such as WooCommerce health, file checksums and installed plugin versions. The WooCommerce health monitor also reads, for the last 7 days of checkout orders, which ones a gateway marked paid without a transaction ID or never marked paid though they carry one: the order and gateway IDs, never a customer's details or a transaction ID itself. After a test order, the checkout monitors read how many test orders were created since and the background jobs that name it (counts and hook names). The background jobs monitor reads counts from Action Scheduler's queue (pending, past due, stuck, failed, and WooCommerce's webhook deliveries) and the names of the hooks that failed, never an action's arguments. The file and theme integrity monitors also read which files look out of place: the names, sizes and dates of PHP files in the WordPress root that WordPress doesn't ship, the names of folders in the plugins folder that hold PHP but no plugin, the locations of .htaccess and .user.ini files under wp-content, the names of scheduled tasks (including any a filter hides from WordPress's own list), the ID, type, status and date of any post or page WordPress's own posts query leaves out, the file and line of code hooked into the filters that decide what WordPress lists, and the names of any malware patterns found — never a file's, a task's or a post's contents. The exposure scan also reads the permissions of wp-config.php and the root .htaccess, and whether PHP runs as wp-config.php's owner. None of them can change plugins, themes, settings or code; the only things they create or change are Relvato's own test data (the test customer below, test orders, form-test entries and test emails). The security review of accounts reads the administrator and other privileged accounts (login name, display name, roles, when the account was created, the domain of its email address and the names of its application passwords), whether each administrator has two-factor sign-in set up in a two-factor plugin the site runs (only whether a method is set up, never a secret or a code), and the ways in that skip the login form: WooCommerce REST API keys (their description, owner, access and the last characters WooCommerce shows) and OAuth clients. Administrator passwords and API keys are never sent.
* While **Test login** is on (off until you turn it on), the plugin keeps one dedicated test customer account (it creates it as a customer, or a subscriber without WooCommerce; never an administrator, and it refuses any account that can do more than shop). For logged-in monitors, a request signed by Relvato signs Relvato's browser in as that account (a session cookie, nothing stored). To test the real login form, Relvato can ask for that account's login: the plugin sets a new random password on it and returns the username and that password over the signed connection. Relvato can also have WordPress send that account's lost-password email (to the Relvato test inbox), to check the reset email goes out. No other account's password is set or sent.
* While **AI assistant abilities** are on, an AI assistant working in your WordPress admin (as an administrator) can ask the plugin for the site's status, its monitors or the fix brief for a run, or start monitors; each request goes to app.relvato.com, and nothing is sent until an assistant asks.
* While connected, your homepage carries `<meta name="relvato-site">` with your Relvato site's ID, so Relvato can confirm the connection from outside. It isn't a link and shows nothing to visitors.

**Relvato real-user speed measurement (app.relvato.com).** While real-user Web Vitals is on (off until you turn it on), a small script on your public pages measures how fast each page loads for a sample of visitors and sends the timings, the page type, whether the device is a phone or a computer, and (for slow pages) the slow element and resource to app.relvato.com/api/vitals. It sets no cookies and doesn't identify visitors. The script is part of the plugin (assets/vitals-beacon.js); nothing is loaded from Relvato.

**Relvato test inbox (verify.relvato.com).** During a contact-form test (while form tests are on) or an email monitor, the test message goes to a Relvato address for your site instead of to your team, so Relvato can confirm it arrived.

**WordPress.org (api.wordpress.org, downloads.wordpress.org).** File integrity compares your WordPress core and plugin files with WordPress.org's published checksums. Rolling a plugin back or reinstalling it downloads that version from WordPress.org. See the [WordPress.org privacy policy](https://wordpress.org/about/privacy/).


== Changelog ==

= 1.80.4 (2026-12-18) =
* Fixed: on a site with WooCommerce 11.4 or later that shows PHP warnings on its pages, the list of the site's AI abilities could come back unreadable, so the exposure scan couldn't say which abilities anyone may run. WooCommerce's new product-term abilities raise a warning when asked whether a visitor may use them; Relvato still asks, and the warning no longer reaches its answer.

= 1.80.3 (2026-11-26) =
* New: after a checkout monitor places a test order, it reads the order back: whether WooCommerce left it "pending payment" or failed, how many test orders that one checkout created (a marketplace's sub-orders aside), and the background jobs that name the order. Each is a warning, never a failed run, so no second order is placed to look again.
* New: the WooCommerce health monitor compares orders with their payments as far as the orders themselves can tell: orders marked paid with no transaction ID through a gateway that records one on its other orders, and orders never marked paid (still "pending payment", or cancelled unpaid) that already carry one, where that gateway's other unpaid orders carry none, over the last 7 days. It never reads your payment provider's account.
* New: the Background jobs monitor also reads Action Scheduler's failed actions of the last 24 hours (with the hooks that fail most) and WooCommerce's webhook deliveries on their own: how many are waiting, more than an hour past due, or failed. A run of failures, or webhook deliveries that fail or wait, is reported even while the queue keeps moving.
* New: an Undo that would put an older plugin back on a database its update changed becomes a plan. Before every plugin update, the plugin notes the database's layout; if the update added, changed or removed a table, or moved a database-version setting, WordPress → Relvato no longer offers the Undo. It shows what changed, how many orders and new accounts arrived since, and the ways forward: keep the new version and fix forward, or restore a backup to a staging copy first. A rollback asked for anyway is refused with the same reason. A migration that only rewrites data, without changing a table's layout, can't be seen this way, so such an Undo stays as it was.

= 1.80.2 (2026-11-25) =
* Change: verified against WordPress 7.2-RC3. Relvato runs its plugin inside a real WordPress on every release, so this is a result rather than a claim.

= 1.80.1 (2026-11-25) =
* Fixed: code that runs from a file outside the WordPress folder (a file the host loads before WordPress, or a plugin installed through a link to another folder) was reported as code in a file in the WordPress root. It's no longer reported; a PHP file really in the root still is.

= 1.80.0 (2026-11-22) =
* Added: file integrity compares WordPress's own list of scheduled tasks with the list stored in the database, and reports a task that a filter hides from WordPress, naming the code that hides it (file and line). Malware hides the task that reinstalls it this way.
* Added: file integrity compares the posts and pages in the database with what WordPress's own posts query returns, and reports any it leaves out (by ID, type, status and date, never the title or content), naming the code that filters the query. Malware hides the spam pages it publishes this way.
* Added: file integrity names the code hooked into the filters that decide what WordPress lists: the Users screen, the Plugins screen, the scheduled tasks and every database query, with its file and line.
* Changed: the scan for scheduled tasks that carry code, and the scheduled tasks quarantine mode compares, now include tasks a filter hides from WordPress's list.

= 1.79.3 (2026-11-16) =
* Changed: wp-content/secrets.php, the Secrets API drop-in WordPress 7.2 adds (hosts use it to keep the encryption key in their own key manager), is treated like WordPress's other drop-ins, so code it hooks in is no longer reported as unexpected.

= 1.79.2 (2026-11-15) =
* Fixed: an index.php in the uploads folder that only sends a "404 Not Found" or "403 Forbidden" status (as some security and cache plugins add, to hide a folder) is no longer counted as a PHP file by the exposure scan. A redirect or any other code still is.
* Changed: the exposure scan names the PHP files it finds in the uploads folder (their paths inside uploads, at most 20), and says where uploads are served from so Relvato can tell whether the server refuses to run PHP there. Never their contents.

= Earlier versions =
* The full history is at https://www.relvato.com/changelog
