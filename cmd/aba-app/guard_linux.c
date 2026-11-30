//go:build linux

// The app's guard on Linux (WebKitGTK), on top of what Wails does (it
// refuses bridge calls from any page but its own): no navigation away from
// the app's page, no new windows, no downloads, no permissions, no context
// menu. See guard_unix.go.

#include <gtk/gtk.h>
#include <webkit2/webkit2.h>
#include <epoxy/egl.h>
#include <epoxy/gl.h>
#include <stdio.h>
#include <string.h>
#include "_cgo_export.h"

static volatile int aba_state = 0; // 0 not yet, 1 in place, -1 failed
static volatile long aba_counts[5];  // navigations, frames, new windows, downloads, permissions
static char aba_last[300];

static void aba_note(int which, const char *what, const char *uri) {
	aba_counts[which]++;
	snprintf(aba_last, sizeof aba_last, "%s %.200s", what, uri ? uri : "");
}

static int aba_ok(const char *uri) { return uri != NULL && abaAllowedNavigation((char *)uri) != 0; }

static gboolean aba_decide(WebKitWebView *v, WebKitPolicyDecision *d, WebKitPolicyDecisionType t, gpointer u) {
	if (t == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION || t == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
		WebKitNavigationAction *a = webkit_navigation_policy_decision_get_navigation_action(WEBKIT_NAVIGATION_POLICY_DECISION(d));
		const char *uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(a));
		if (t == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
			aba_note(2, "new window", uri);
			webkit_policy_decision_ignore(d);
			return TRUE;
		}
		if (!aba_ok(uri)) {
			aba_note(0, "navigation", uri);
			webkit_policy_decision_ignore(d);
			return TRUE;
		}
		return FALSE;
	}
	if (t == WEBKIT_POLICY_DECISION_TYPE_RESPONSE) {
		WebKitResponsePolicyDecision *r = WEBKIT_RESPONSE_POLICY_DECISION(d);
		const char *uri = webkit_uri_request_get_uri(webkit_response_policy_decision_get_request(r));
		if (!webkit_response_policy_decision_is_mime_type_supported(r)) {
			aba_note(3, "download", uri);
			webkit_policy_decision_ignore(d);
			return TRUE;
		}
		if (!aba_ok(uri)) {
			aba_note(webkit_response_policy_decision_is_main_frame_main_resource(r) ? 0 : 1, "load", uri);
			webkit_policy_decision_ignore(d);
			return TRUE;
		}
	}
	return FALSE;
}

static GtkWidget *aba_create(WebKitWebView *v, WebKitNavigationAction *a, gpointer u) {
	aba_note(2, "new window", webkit_uri_request_get_uri(webkit_navigation_action_get_request(a)));
	return NULL;
}

static gboolean aba_permission(WebKitWebView *v, WebKitPermissionRequest *r, gpointer u) {
	aba_note(4, "permission", G_OBJECT_TYPE_NAME(r));
	webkit_permission_request_deny(r);
	return TRUE;
}

static void aba_download(WebKitWebContext *c, WebKitDownload *d, gpointer u) {
	WebKitURIRequest *r = webkit_download_get_request(d);
	aba_note(3, "download", r ? webkit_uri_request_get_uri(r) : "");
	webkit_download_cancel(d);
}

static gboolean aba_menu(WebKitWebView *v, WebKitContextMenu *m, GdkEvent *e, WebKitHitTestResult *h, gpointer u) {
	return TRUE; // no context menu (Inspect Element, Open Link, Save…)
}

static char aba_trouble[300];

static void aba_crashed(WebKitWebView *v, WebKitWebProcessTerminationReason r, gpointer u) {
	snprintf(aba_trouble, sizeof aba_trouble, "the page's process ended (%s)", r == WEBKIT_WEB_PROCESS_CRASHED ? "crashed" : r == WEBKIT_WEB_PROCESS_EXCEEDED_MEMORY_LIMIT ? "out of memory" : "ended");
}

static gboolean aba_load_failed(WebKitWebView *v, WebKitLoadEvent e, gchar *uri, GError *err, gpointer u) {
	snprintf(aba_trouble, sizeof aba_trouble, "loading %.120s failed: %.150s", uri ? uri : "", err ? err->message : "");
	return FALSE;
}

const char *aba_guard_trouble(void) { return aba_trouble; }

static int aba_debug = 0;
void aba_guard_debug(int on) { aba_debug = on; }

// Debug (--debug-log): what state the page is in, a few seconds after load.
static void aba_probe_done(GObject *o, GAsyncResult *res, gpointer u) {
	GError *err = NULL;
	JSCValue *v = webkit_web_view_evaluate_javascript_finish(WEBKIT_WEB_VIEW(o), res, &err);
	if (v == NULL) { printf("ABA-PROBE error: %s\n", err ? err->message : "?"); if (err) g_error_free(err); fflush(stdout); return; }
	char *s = jsc_value_to_string(v);
	printf("ABA-PROBE %s\n", s);
	fflush(stdout);
	g_free(s);
	g_object_unref(v);
}

static gboolean aba_probe(gpointer data) {
	const char *js = "JSON.stringify({ready: document.readyState, url: location.href, started: !!window.__abaStarted, errors: window.__abaErrors || null, go: typeof window.go, wails: typeof window.wails, runtime: typeof window.runtime, mode: document.body && document.body.dataset.mode, scripts: [...document.scripts].map(s => (s.type || 'classic') + ' ' + (s.src || 'inline'))})";
	webkit_web_view_evaluate_javascript(WEBKIT_WEB_VIEW(data), js, -1, NULL, NULL, NULL, aba_probe_done, NULL);
	return G_SOURCE_CONTINUE;
}

static WebKitWebView *aba_find(GtkWidget *w) {
	if (WEBKIT_IS_WEB_VIEW(w)) return WEBKIT_WEB_VIEW(w);
	if (!GTK_IS_CONTAINER(w)) return NULL;
	WebKitWebView *found = NULL;
	GList *kids = gtk_container_get_children(GTK_CONTAINER(w));
	for (GList *l = kids; l != NULL && found == NULL; l = l->next) found = aba_find(GTK_WIDGET(l->data));
	g_list_free(kids);
	return found;
}

static gboolean aba_attach(gpointer u) {
	if (aba_state != 0) return G_SOURCE_REMOVE;
	WebKitWebView *v = NULL;
	GList *tops = gtk_window_list_toplevels();
	for (GList *l = tops; l != NULL && v == NULL; l = l->next) v = aba_find(GTK_WIDGET(l->data));
	g_list_free(tops);
	if (v == NULL) return G_SOURCE_REMOVE; // not made yet: Go asks again
	WebKitSettings *s = webkit_web_view_get_settings(v);
	// (Not "enable-javascript-markup": that takes every <script> out of the
	// page, the app's own too.)
	g_object_set(G_OBJECT(s),
		"enable-developer-extras", FALSE,
		"javascript-can-open-windows-automatically", FALSE,
		"allow-file-access-from-file-urls", FALSE,
		"allow-universal-access-from-file-urls", FALSE,
		"enable-media-stream", FALSE,
		"enable-webrtc", FALSE,
		"enable-encrypted-media", FALSE,
		NULL);
	if (aba_debug) g_object_set(G_OBJECT(s), "enable-write-console-messages-to-stdout", TRUE, NULL);
	g_signal_connect(v, "web-process-terminated", G_CALLBACK(aba_crashed), NULL);
	g_signal_connect(v, "load-failed", G_CALLBACK(aba_load_failed), NULL);
	gulong ids[5];
	ids[0] = g_signal_connect(v, "decide-policy", G_CALLBACK(aba_decide), NULL);
	ids[1] = g_signal_connect(v, "create", G_CALLBACK(aba_create), NULL);
	ids[2] = g_signal_connect(v, "permission-request", G_CALLBACK(aba_permission), NULL);
	ids[3] = g_signal_connect(v, "context-menu", G_CALLBACK(aba_menu), NULL);
	ids[4] = g_signal_connect(webkit_web_view_get_context(v), "download-started", G_CALLBACK(aba_download), NULL);
	for (int i = 0; i < 5; i++) {
		if (ids[i] == 0) {
			snprintf(aba_last, sizeof aba_last, "couldn't connect signal %d", i);
			aba_state = -1;
			return G_SOURCE_REMOVE;
		}
	}
	if (aba_debug) g_timeout_add_seconds(4, aba_probe, v);
	aba_state = 1;
	return G_SOURCE_REMOVE;
}

void aba_guard_try(void) { g_idle_add(aba_attach, NULL); }
int aba_guard_state(void) { return aba_state; }
long aba_guard_count(int which) { return (which >= 0 && which < 5) ? aba_counts[which] : 0; }
const char *aba_guard_last(void) { return aba_last; }

static char aba_engine_name[64];
const char *aba_engine(void) {
	snprintf(aba_engine_name, sizeof aba_engine_name, "WebKitGTK %u.%u.%u", webkit_get_major_version(), webkit_get_minor_version(), webkit_get_micro_version());
	return aba_engine_name;
}

// ---- a secret, in a window of the app's own (never on the page) ----

struct aba_msg { const char *title, *text; volatile int done; };

static void aba_selectable(GtkWidget *w, gpointer u) {
	if (GTK_IS_LABEL(w)) gtk_label_set_selectable(GTK_LABEL(w), TRUE);
}

static gboolean aba_private_show(gpointer data) {
	struct aba_msg *m = data;
	GtkWidget *d = gtk_message_dialog_new(NULL, GTK_DIALOG_MODAL, GTK_MESSAGE_INFO, GTK_BUTTONS_OK, "%s", m->title);
	gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", m->text);
	gtk_container_foreach(GTK_CONTAINER(gtk_message_dialog_get_message_area(GTK_MESSAGE_DIALOG(d))), aba_selectable, NULL);
	gtk_window_set_title(GTK_WINDOW(d), "ABA");
	gtk_window_set_keep_above(GTK_WINDOW(d), TRUE);
	gtk_dialog_run(GTK_DIALOG(d));
	gtk_widget_destroy(d);
	m->done = 1;
	return G_SOURCE_REMOVE;
}

void aba_show_private(const char *title, const char *text) {
	struct aba_msg m = { title, text, 0 };
	g_idle_add(aba_private_show, &m);
	while (!m.done) g_usleep(50000);
}

// ---- what draws the page: a GPU, or Mesa's software renderer ----

// aba_gl_renderer writes the OpenGL renderer this machine gives programs
// (asked of EGL, without a window) into out: "llvmpipe (LLVM 19…)" in a VM
// without a GPU. WebKit doesn't tell the page (it says "Apple GPU"), and
// the page draws a lighter scene for software. "" if EGL can't say.
void aba_gl_renderer(char *out, int n) {
	out[0] = 0;
	if (!epoxy_has_egl()) return;
	EGLDisplay d = EGL_NO_DISPLAY;
	if (epoxy_has_egl_extension(EGL_NO_DISPLAY, "EGL_MESA_platform_surfaceless"))
		d = eglGetPlatformDisplayEXT(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
	if (d == EGL_NO_DISPLAY) return;
	EGLint major, minor;
	if (!eglInitialize(d, &major, &minor)) return;
	if (eglBindAPI(EGL_OPENGL_ES_API)) {
		EGLint attrs[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE };
		EGLConfig cfg = EGL_NO_CONFIG_KHR; // (surfaceless displays may have no configs at all)
		EGLint got = 0;
		if (!eglChooseConfig(d, attrs, &cfg, 1, &got) || got != 1) cfg = EGL_NO_CONFIG_KHR;
		{
			EGLint cattrs[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
			EGLContext c = eglCreateContext(d, cfg, EGL_NO_CONTEXT, cattrs);
			if (c != EGL_NO_CONTEXT) {
				if (eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, c)) {
					const char *r = (const char *)glGetString(GL_RENDERER);
					if (r) snprintf(out, n, "%s", r);
					eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
				}
				eglDestroyContext(d, c);
			}
		}
	}
	eglTerminate(d);
}
