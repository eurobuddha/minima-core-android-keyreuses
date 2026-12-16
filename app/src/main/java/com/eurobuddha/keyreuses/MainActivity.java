package com.eurobuddha.keyreuses;

import com.eurobuddha.minimaapi.MinimaAPI;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.text.HtmlCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.NumberFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * KeyUses — audits this node's keys (classic 64/3 and block-as-keyuses 128/4) for
 * one-time-signature (Winternitz) re-use.
 *
 * <p>Native port of the KeyUses MiniDapp ({@code mds/keyuses/minidapp/index.html} v0.1.55),
 * upgraded to Pandamonium KeyUses 1.9.97's scope: the node's seed ({@code vault action:seed})
 * derives all 64 classic and 32 block-as-keyuses default public keys on-device
 * ({@link KeyDerive}), merged with {@code keys action:list} ({@link AuditSelection}), addresses
 * derived on-device, and two parallel HTTPS lookups against the hosted archive index. The seed
 * is only ever an input to the derivation; it is never stored, displayed or sent.
 *
 * <p>The dapp is a single vertically-scrolling column, so the whole UI is built programmatically
 * into the layout's container — the fleet idiom.
 */
public class MainActivity extends AppCompatActivity {

    private static final String VERSION = "0.1.9";

    private NodeApi node;
    private AuditApi api;

    private LinearLayout container;
    private LinearLayout pairingBanner;
    private LinearLayout runButton;
    private TextView runLabel;
    private ProgressBar runSpinner;
    private TextView statusBox;
    private LinearLayout resultsBox;

    private boolean busy = false;

    private final java.util.concurrent.ExecutorService worker =
            java.util.concurrent.Executors.newSingleThreadExecutor();
    /** Bumped per run and on destroy so a stale worker/network callback cannot touch the UI. */
    private int generation;
    private AuditSelection selection;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Deliberately NOT FLAG_SECURE. This screen shows public keys and addresses only — no seed,
        // no private key, nothing that can move funds, and the audit already sends exactly this
        // data to the backend. Sharing a screenshot of the verdict (to an exchange, to support, in
        // a disclosure) is a first-class use of this app, so blocking capture would cost more than
        // it protects. FLAG_SECURE belongs in the node app, which renders the seed phrase.
        setContentView(R.layout.activity_main);
        container = findViewById(R.id.container);

        final View scroll = findViewById(R.id.scroll);
        ViewCompat.setOnApplyWindowInsetsListener(scroll, (v, insets) -> {
            final Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return insets;
        });

        node = new NodeApi(this, enabled -> setPaired(enabled));
        api = new AuditApi(this);

        buildUi();

        // A miscompiled SHA3 would derive wrong addresses, and a wrong address looks like "never
        // spent" — i.e. it would report SAFE. Refuse to run rather than reassure wrongly.
        if (!Sha3.selfTest()) {
            runButton.setEnabled(false);
            runButton.setAlpha(0.5f);
            showError("Internal error: the SHA3-256 self-test failed, so addresses cannot be "
                    + "derived safely. This build is broken — do not trust any result from it.");
        }
    }

    @Override
    protected void onDestroy() {
        generation++;
        worker.shutdownNow();
        if (node != null) node.onDestroy();
        if (api != null) api.onDestroy();
        super.onDestroy();
    }

    /* ====================== the audit ====================== */

    private boolean live(int request) {
        return request == generation && !isFinishing() && !isDestroyed();
    }

    private void fail(int request, String message) {
        if (!live(request)) return;
        setBusy(false);
        showError(message);
    }

    private void nodeError(int request, String message) {
        if (!live(request)) return;
        setBusy(false);
        if (NodeApi.ERR_NOT_ENABLED.equals(message)) setPaired(false); else showError(message);
    }

    private void runAudit() {
        if (busy) return;
        clearError();
        setBusy(true);
        resultsBox.removeAllViews();
        resultsBox.setVisibility(View.GONE);
        selection = null;
        final int request = ++generation;

        // 1. the base seed — input to the derivation only
        node.cmd("vault action:seed", new NodeApi.Cb() {
            @Override public void onResult(JSONObject json) {
                if (!live(request)) return;
                setPaired(true);
                final JSONObject resp = json == null ? null : json.optJSONObject("response");
                final String seed = resp == null ? "" : resp.optString("seed", "");
                if (!Boolean.TRUE.equals(json.opt("status")) || !seed.matches("0x[0-9a-fA-F]{64}")) {
                    fail(request, Copy.ERR_SEED);
                    return;
                }
                // 2. the keys the node actually holds, with their counters
                node.cmd("keys action:list", new NodeApi.Cb() {
                    @Override public void onResult(JSONObject json) {
                        if (!live(request)) return;
                        final JSONObject resp = json == null ? null : json.optJSONObject("response");
                        final JSONArray keys = resp == null ? null : resp.optJSONArray("keys");
                        if (keys == null || !Boolean.TRUE.equals(json.opt("status"))) {
                            fail(request, Copy.ERR_KEYS);
                            return;
                        }
                        derive(request, seed, keys.toString());
                    }
                    @Override public void onError(String message) { nodeError(request, message); }
                });
            }
            @Override public void onError(String message) { nodeError(request, message); }
        });
    }

    /** 3. derive the 96 default public keys off the main thread, merge, then 4. audit. */
    private void derive(int request, String seedHex, String nodeKeys) {
        worker.submit(() -> {
            final AuditSelection chosen;
            try {
                final byte[] seed = KeyDerive.unhex(seedHex);
                final String derived = KeyDerive.defaultKeys(seed, done -> runOnUiThread(() -> {
                    if (live(request)) runLabel.setText(Copy.progress(done));
                })).toString();
                java.util.Arrays.fill(seed, (byte) 0);
                chosen = new AuditSelection(nodeKeys, derived);
            } catch (Exception unavailable) {
                runOnUiThread(() -> fail(request, Copy.ERR_DERIVE));
                return;
            }
            runOnUiThread(() -> {
                if (!live(request)) return;
                runLabel.setText("Auditing…");
                selection = chosen;
                api.audit(chosen.publicKeys, chosen.hexAddresses, new AuditApi.Cb() {
                    @Override
                    public void onResult(List<KeyAudit.Usage> usage, List<KeyAudit.Reuse> reuse, long tip) {
                        if (!live(request)) return;
                        setBusy(false);
                        renderResults(KeyAudit.join(chosen.keys, usage, reuse, chosen.addresses), tip);
                    }
                    @Override public void onError(String message) { fail(request, message); }
                });
            });
        });
    }

    private static int exactInt(JSONObject row, String name, int absent) {
        if (!row.has(name)) return absent;
        try { return new java.math.BigDecimal(row.get(name).toString()).intValueExact(); }
        catch (Exception invalid) { return -1; }
    }


    /* ====================== rendering ====================== */

    private void renderResults(KeyAudit.Result r, long archiveTip) {
        resultsBox.removeAllViews();

        // Public evidence is the audit's unit of completeness (Pandamonium 1.9.97): derived keys
        // legitimately have no local counter, so a missing counter alone is not "incomplete".
        if (!r.publicComplete) resultsBox.addView(noticeCard(Copy.INCOMPLETE, Design.WARN));
        final TextView scope = text(Copy.scope(r.classicKeys, r.blockKeys), 12f, Design.DIM, Typeface.NORMAL);
        scope.setPadding(0, 0, 0, dp(12));
        resultsBox.addView(scope);
        if (r.derivationMismatch) {
            resultsBox.addView(noticeCard(Copy.MISMATCH, Design.RISK));
        }
        if (r.exhaustion) {
            resultsBox.addView(noticeCard(Copy.EXHAUSTION, Design.WARN));
        }

        resultsBox.addView(verdictCard(r));
        resultsBox.addView(tableCard(r, archiveTip));
        resultsBox.setVisibility(View.VISIBLE);
    }

    private View verdictCard(KeyAudit.Result r) {
        final int color;
        final String title, body;
        switch (r.verdict) {
            case REUSE_RISK:
                color = Design.RISK;
                title = Copy.REUSE_RISK_TITLE;
                body = Copy.reuseRiskBody(num(r.worstReuse));
                break;
            case RISK_HEURISTIC:
                color = Design.RISK;
                title = Copy.RISK_TITLE;
                body = Copy.RISK_BODY;
                break;
            case MULTI_SIG:
                color = Design.WARN;
                title = Copy.MULTI_TITLE;
                body = Copy.multiBody(num(r.multiSigned));
                break;
            case OK:
            default:
                // Clean = matching public evidence for every key. Keys without a local counter
                // (derived, not held) are judged on public history alone, as in Pandamonium;
                // the keyuses recommendation still needs `complete` (see addRecoBlocks).
                color = r.publicComplete ? Design.OK : Design.WARN;
                title = r.publicComplete ? Copy.OK_TITLE : Copy.PARTIAL;
                body = r.publicComplete ? Copy.OK_BODY : Copy.INCOMPLETE;
                break;
        }

        final int soft = color == Design.OK ? Design.OK_SOFT
                : color == Design.WARN ? Design.WARN_SOFT : Design.RISK_SOFT;

        final LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(Design.card(this, soft, Design.alpha(color, 0x59), 14));
        card.setPadding(dp(20), dp(20), dp(20), dp(20));
        card.setLayoutParams(marginParams(0, 0, 0, 14));

        final TextView h = text(title, 19f, color, Typeface.BOLD);
        h.setGravity(Gravity.CENTER);
        card.addView(h);

        final TextView p = html(body, 13.5f, Design.TEXT);
        p.setGravity(Gravity.CENTER);
        p.setPadding(0, dp(8), 0, 0);
        p.setLineSpacing(dp(3), 1f);
        card.addView(p);

        // Confirmed re-use gets the "why this happened" list; the advice there is migrate, not
        // resync better, so it deliberately does NOT show the keyuses recommendation
        // (index.html:288, :297).
        if (r.verdict == KeyAudit.Verdict.REUSE_RISK) {
            card.addView(insetBlock(Copy.WHY_LABEL, Copy.WHY_LIST, false));
        } else if (r.verdict == KeyAudit.Verdict.RISK_HEURISTIC) {
            card.addView(insetBlock(Copy.HOW_LABEL, Copy.HOW_LIST, false));
            card.addView(insetBlock(Copy.DO_LABEL, Copy.DO_LIST, false));
            addRecoBlocks(card, r);
        } else {
            addRecoBlocks(card, r);
        }

        return card;
    }

    /**
     * The keyuses recommendation applies to classic keys only; 128/4 keys get the block-height
     * note instead (index.html:299-314).
     */
    private void addRecoBlocks(LinearLayout card, KeyAudit.Result r) {
        if (r.complete && r.classicKeys > 0 && r.recommendedKeyUses < 262144) {
            card.addView(recoBlock(r.recommendedKeyUses, r.blockKeys > 0));
        }
        if (r.blockKeys > 0) {
            card.addView(insetBlock(Copy.BLK_NOTE_LABEL, Copy.BLK_NOTE, false));
        }
    }

    /** The .reco box: the exact command to run on the next seed re-sync, tap to copy. */
    private View recoBlock(long keyuses, boolean mixedSchemes) {
        final String cmd = Copy.recoCommand(keyuses);
        final LinearLayout box = (LinearLayout) insetBlock(
                Copy.RECO_LABEL + (mixedSchemes ? Copy.RECO_LABEL_CLASSIC_SUFFIX : ""), null, true);
        final TextView code = text(cmd, 12f, Design.ACCENT, Typeface.NORMAL);
        code.setTypeface(Typeface.MONOSPACE);
        code.setLineSpacing(dp(3), 1f);
        box.addView(code);
        box.setOnClickListener(v -> copy(cmd, "Command copied"));
        return box;
    }

    private View insetBlock(String label, String bodyHtml, boolean empty) {
        final LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(Design.card(this, Design.INSET, Design.BORDER, 10));
        box.setPadding(dp(14), dp(14), dp(14), dp(14));
        box.setLayoutParams(marginParams(0, 14, 0, 0));

        final TextView l = text(label, 10.5f, Design.DIM, Typeface.BOLD);
        l.setLetterSpacing(0.08f);
        box.addView(l);

        if (!empty && bodyHtml != null) {
            final TextView b = html(bodyHtml, 12.5f, Design.TEXT);
            b.setPadding(0, dp(8), 0, 0);
            b.setLineSpacing(dp(4), 1f);
            box.addView(b);
        }
        return box;
    }

    private View noticeCard(String body, int color) {
        final int soft = color == Design.WARN ? Design.WARN_SOFT : Design.RISK_SOFT;
        final TextView t = html(body, 12.5f, color);
        t.setBackground(Design.card(this, soft, Design.alpha(color, 0x59), 10));
        t.setPadding(dp(14), dp(14), dp(14), dp(14));
        t.setLineSpacing(dp(3), 1f);
        t.setLayoutParams(marginParams(0, 0, 0, 12));
        return t;
    }

    /* ---------- results table ---------- */

    // Weighted columns keep every count visible; the warning badge stays with its key.
    private static final int COL_ADDR = 190, COL_USES = 66, COL_SIGS = 82, COL_COINS = 66;

    private View tableCard(KeyAudit.Result r, long archiveTip) {
        final LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(Design.card(this, Design.CARD, Design.BORDER, 16));
        card.setPadding(dp(12), dp(16), dp(12), dp(16));
        card.setLayoutParams(marginParams(0, 0, 0, 14));

        final LinearLayout table = new LinearLayout(this);
        table.setOrientation(LinearLayout.VERTICAL);

        renderKeySections(table,r);

        card.addView(table);

        final TextView cov = text(Copy.coverage(archiveTip), 10.5f, Design.DIM, Typeface.NORMAL);
        cov.setPadding(dp(2), dp(14), dp(2), 0);
        cov.setLineSpacing(dp(3), 1f);
        card.addView(cov);

        return card;
    }

    /** "Node · Node seed · classic" etc. — where this row's key came from. */
    private String sourceLabel(int index) {
        if (selection == null || index < 1 || index > selection.origins.size()) return "";
        final int flags = selection.origins.get(index - 1);
        final List<String> names = new ArrayList<>();
        if ((flags & AuditSelection.NODE) != 0) names.add(Copy.SRC_NODE);
        if ((flags & AuditSelection.CLASSIC) != 0) names.add(Copy.SRC_CLASSIC);
        if ((flags & AuditSelection.BLOCK) != 0) names.add(Copy.SRC_BLOCK);
        return String.join(" · ", names);
    }

    /**
     * Group display rows by family without changing their audit identity or source mapping.
     * Rows are numbered 1..n within their family (Classic 1–64, Block 1–32, like Pandamonium);
     * view tags keep Row.index, the audit identity, and the source label says where the key
     * came from. The section heading carries the per-family count.
     */
    private void renderKeySections(LinearLayout table, KeyAudit.Result result) {
        for (int group = 0; group < 3; group++) {
            final List<KeyAudit.Row> rows = new ArrayList<>();
            for (KeyAudit.Row auditRow : result.rows) {
                final int rowGroup = auditRow.family == KeyAudit.Family.BLOCK ? 1
                        : auditRow.family == KeyAudit.Family.CLASSIC ? 0 : 2;
                if (rowGroup == group) rows.add(auditRow);
            }
            if (rows.isEmpty()) continue;

            final LinearLayout section = new LinearLayout(this);
            section.setOrientation(LinearLayout.VERTICAL);
            section.setTag("keyuses.section." + group);
            section.setLayoutParams(marginParams(0, group == 0 ? 0 : 24, 0, 0));

            final String name = group == 0 ? "Classic keys"
                    : group == 1 ? "Block-as-keyuses keys" : "Unrecognized key shape";
            final TextView heading = text(name + " · " + rows.size(), 15f, Design.ACCENT, Typeface.BOLD);
            heading.setBackground(Design.card(this, Design.ACCENT_SOFT, Design.BORDER, 8));
            heading.setPadding(dp(12), dp(14), dp(12), dp(14));
            heading.setLayoutParams(marginParams(0, 0, 0, 12));
            androidx.core.view.ViewCompat.setAccessibilityHeading(heading, true);
            section.addView(heading);
            section.addView(headerRow());

            int displayIndex = 0;
            for (KeyAudit.Row auditRow : rows) section.addView(row(auditRow, ++displayIndex));
            table.addView(section);
        }
    }

    private View headerRow() {
        final LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, 0, 0, dp(8));

        row.addView(headerCell("Address (tap to copy)", COL_ADDR, Gravity.START));
        row.addView(headerCell("Node uses", COL_USES, Gravity.END));
        row.addView(headerCell("On-chain signatures", COL_SIGS, Gravity.END));
        row.addView(headerCell("Spent coins", COL_COINS, Gravity.END));


        final LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.addView(row);
        wrap.addView(divider());
        return wrap;
    }

    private TextView headerCell(String s, int widthDp, int gravity) {
        final TextView t = text(s, 9.5f, Design.DIM, Typeface.BOLD);
        t.setLetterSpacing(0.06f);
        t.setAllCaps(true);
        t.setGravity(gravity);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,widthDp));
        t.setPadding(dp(4), 0, dp(4), 0);
        return t;
    }

    private View row(final KeyAudit.Row r, int displayIndex) {
        final LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(9), 0, dp(9));

        // address cell: "#N" then the Mx address, wrapping inside its column
        final LinearLayout addrCell = new LinearLayout(this);
        addrCell.setOrientation(LinearLayout.VERTICAL);
        addrCell.setLayoutParams(new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,COL_ADDR));
        addrCell.setPadding(dp(4), 0, dp(4), 0);

        final TextView n = text("#" + displayIndex + (r.family == KeyAudit.Family.BLOCK ? " · 128/4" : ""),
                9.5f, Design.DIM_2, Typeface.NORMAL);
        n.setTag("keyuses.number."+r.index);
        addrCell.addView(n);
        final String source = sourceLabel(r.index);
        if (!source.isEmpty()) addrCell.addView(text(source, 9.5f, Design.DIM_2, Typeface.NORMAL));

        final TextView a = text(r.address, 9.5f, Design.DIM, Typeface.NORMAL);
        a.setTypeface(Typeface.MONOSPACE);
        a.setLineSpacing(dp(1), 1f);
        addrCell.addView(a);

        addrCell.setOnClickListener(v -> {
            copy(r.address, "Address copied");
            a.setTextColor(Design.ACCENT);
            a.postDelayed(() -> a.setTextColor(Design.DIM), 1300);
        });
        row.addView(addrCell);

        row.addView(numCell(r.local < 0 ? "—" : num(r.local), COL_USES));
        row.addView(numCell(num(r.sigs), COL_SIGS));
        row.addView(numCell(num(r.coins), COL_COINS));

        // status chip
        final String label;
        final int fg, bg;
        // Public evidence decides the chip; a missing local counter shows as a dash, not Unknown.
        // Any confirmed re-use is red; 2+ signatures without one are amber, never green.
        switch (r.reused ? KeyAudit.Status.REUSED : r.risk ? KeyAudit.Status.AT_RISK
                : !r.publicChecked ? KeyAudit.Status.UNKNOWN
                : r.multiSigned() ? KeyAudit.Status.MULTI_SIG : KeyAudit.Status.OK) {
            case REUSED:
                fg = Design.RISK;
                bg = Design.RISK_SOFT;
                label = "RE-USED" + (r.reuseCount > 0 ? " ×" + r.reuseCount : "");
                break;
            case MULTI_SIG:
                fg = Design.WARN;
                bg = Design.WARN_SOFT;
                label = "USED ×" + num(r.sigs);
                break;
            case AT_RISK:
                fg = Design.RISK;
                bg = Design.RISK_SOFT;
                label = "AT RISK";
                break;
            case UNKNOWN:
                fg = Design.WARN;
                bg = Design.WARN_SOFT;
                label = "Unknown";
                break;
            default:
                fg = Design.OK;
                bg = Design.OK_SOFT;
                label = r.sigs > 0 ? "USED 1" : "UNUSED";
                break;
        }

        final TextView chip = text(label, 9.5f, fg, Typeface.BOLD);
        chip.setBackground(Design.chip(this, bg));
        chip.setPadding(dp(8), dp(3), dp(8), dp(3));
        chip.setGravity(Gravity.CENTER);

        chip.setTag("keyuses.status."+r.index);
        n.setTextColor(fg);
        addrCell.addView(chip, 1);

        final LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.addView(row);
        wrap.addView(divider());
        return wrap;
    }

    private TextView numCell(String s, int widthDp) {
        final TextView t = text(s, 12f, Design.TEXT, Typeface.NORMAL);
        t.setMaxLines(1);
        t.setAutoSizeTextTypeUniformWithConfiguration(8,12,1,TypedValue.COMPLEX_UNIT_SP);
        t.setGravity(Gravity.END);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,widthDp));
        t.setPadding(dp(4), 0, dp(4), 0);
        return t;
    }

    private View divider() {
        final View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(0.5f))));
        v.setBackgroundColor(Design.BORDER);
        return v;
    }

    /* ====================== static chrome ====================== */

    private void buildUi() {
        container.addView(badge());
        container.addView(title());
        container.addView(subtitle());
        container.addView(pairingBanner = pairingBanner());
        container.addView(controlsCard());

        resultsBox = new LinearLayout(this);
        resultsBox.setOrientation(LinearLayout.VERTICAL);
        resultsBox.setVisibility(View.GONE);
        container.addView(resultsBox);

        container.addView(explainerCard());
        container.addView(footer());
    }

    private View badge() {
        final LinearLayout b = new LinearLayout(this);
        b.setOrientation(LinearLayout.HORIZONTAL);
        b.setGravity(Gravity.CENTER_VERTICAL);
        b.setBackground(Design.card(this, Design.ACCENT_SOFT, Design.ACCENT_SOFT, 4));
        b.setPadding(dp(12), dp(5), dp(12), dp(5));

        final View dot = new View(this);
        final LinearLayout.LayoutParams dp6 = new LinearLayout.LayoutParams(dp(6), dp(6));
        dp6.rightMargin = dp(8);
        dot.setLayoutParams(dp6);
        dot.setBackground(Design.dot(Design.ACCENT));
        b.addView(dot);

        final TextView t = text(Copy.BADGE, 10f, Design.ACCENT, Typeface.BOLD);
        t.setLetterSpacing(0.1f);
        b.addView(t);

        final LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.HORIZONTAL);
        wrap.addView(b);
        wrap.setLayoutParams(marginParams(0, 0, 0, 16));
        return wrap;
    }

    private View title() {
        final TextView t = text(Copy.TITLE, 26f, Design.TEXT, Typeface.BOLD);
        t.setLetterSpacing(-0.02f);
        t.setLayoutParams(marginParams(0, 0, 0, 8));
        return t;
    }

    private View subtitle() {
        final TextView t = html(Copy.SUBTITLE, 13.5f, Design.DIM);
        t.setLineSpacing(dp(4), 1f);
        t.setLayoutParams(marginParams(0, 0, 0, 20));
        return t;
    }

    private LinearLayout pairingBanner() {
        final LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(Design.card(this, Design.ACCENT_SOFT, Design.alpha(Design.ACCENT, 0x66), 14));
        card.setPadding(dp(18), dp(18), dp(18), dp(18));
        card.setLayoutParams(marginParams(0, 0, 0, 14));
        card.setVisibility(View.GONE);

        card.addView(text(Copy.ERR_PAIRING_TITLE, 14f, Design.ACCENT, Typeface.BOLD));

        final TextView body = text(Copy.ERR_PAIRING_BODY, 12.5f, Design.TEXT, Typeface.NORMAL);
        body.setPadding(0, dp(6), 0, dp(12));
        body.setLineSpacing(dp(3), 1f);
        card.addView(body);

        final TextView btn = text("Open Minima Core", 13f, 0xFFFFFFFF, Typeface.BOLD);
        btn.setBackground(Design.accentButton(this, 10));
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(14), dp(11), dp(14), dp(11));
        btn.setOnClickListener(v -> openNode());
        card.addView(btn);

        return card;
    }

    private View controlsCard() {
        final LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(Design.card(this, Design.CARD, Design.BORDER, 16));
        card.setPadding(dp(20), dp(20), dp(20), dp(20));
        card.setLayoutParams(marginParams(0, 0, 0, 14));

        runButton = new LinearLayout(this);
        runButton.setOrientation(LinearLayout.HORIZONTAL);
        runButton.setGravity(Gravity.CENTER);
        runButton.setBackground(Design.accentButton(this, 10));
        runButton.setPadding(dp(14), dp(14), dp(14), dp(14));
        runButton.setOnClickListener(v -> runAudit());

        runSpinner = new ProgressBar(this);
        final LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(dp(16), dp(16));
        sp.rightMargin = dp(10);
        runSpinner.setLayoutParams(sp);
        runSpinner.setIndeterminate(true);
        runSpinner.setVisibility(View.GONE);
        runButton.addView(runSpinner);

        runLabel = text("Run Audit", 14.5f, 0xFFFFFFFF, Typeface.BOLD);
        runButton.addView(runLabel);
        card.addView(runButton);

        final TextView privacy = html(Copy.PRIVACY, 11f, Design.DIM);
        privacy.setPadding(0, dp(14), 0, 0);
        privacy.setLineSpacing(dp(3), 1f);
        card.addView(privacy);

        statusBox = html("", 12f, Design.RISK);
        statusBox.setBackground(Design.card(this, Design.RISK_SOFT, Design.alpha(Design.RISK, 0x40), 10));
        statusBox.setPadding(dp(12), dp(12), dp(12), dp(12));
        statusBox.setLineSpacing(dp(3), 1f);
        statusBox.setVisibility(View.GONE);
        statusBox.setLayoutParams(marginParams(0, 14, 0, 0));
        card.addView(statusBox);

        return card;
    }

    private View explainerCard() {
        final LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(Design.card(this, Design.CARD, Design.BORDER, 16));
        card.setPadding(dp(20), dp(20), dp(20), dp(20));
        card.setLayoutParams(marginParams(0, 0, 0, 14));

        final TextView label = text(Copy.EXPLAIN_LABEL, 10.5f, Design.DIM, Typeface.BOLD);
        label.setLetterSpacing(0.08f);
        card.addView(label);

        final TextView body = html(Copy.EXPLAIN_BODY, 12.5f, Design.TEXT);
        body.setPadding(0, dp(10), 0, 0);
        body.setLineSpacing(dp(4), 1f);
        card.addView(body);

        return card;
    }

    private View footer() {
        final TextView t = text("eurobuddha · Minima Ecosystem · KeyUses v" + VERSION,
                10f, Design.DIM_2, Typeface.NORMAL);
        t.setGravity(Gravity.CENTER);
        t.setLetterSpacing(0.05f);
        t.setPadding(0, dp(6), 0, dp(10));
        return t;
    }

    /* ====================== state ====================== */

    private void setBusy(boolean b) {
        busy = b;
        runButton.setEnabled(!b);
        runButton.setAlpha(b ? 0.5f : 1f);
        runSpinner.setVisibility(b ? View.VISIBLE : View.GONE);
        runLabel.setText(b ? "Auditing…" : "Run Audit");
    }

    private void setPaired(boolean enabled) {
        if (pairingBanner != null) {
            pairingBanner.setVisibility(enabled ? View.GONE : View.VISIBLE);
        }
    }

    private void showError(String msg) {
        statusBox.setText(HtmlCompat.fromHtml(msg, HtmlCompat.FROM_HTML_MODE_COMPACT));
        statusBox.setVisibility(View.VISIBLE);
    }

    private void clearError() {
        statusBox.setVisibility(View.GONE);
    }

    private void openNode() {
        Intent i = MinimaAPI.launchNode(this);
        if (i != null) {
            startActivity(i);
        } else {
            Toast.makeText(this, "Minima Core is not installed", Toast.LENGTH_LONG).show();
        }
    }

    private void copy(String s, String toast) {
        final ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("keyuses", s));
        Toast.makeText(this, toast, Toast.LENGTH_SHORT).show();
    }

    /* ====================== view helpers ====================== */

    private TextView text(String s, float sizeSp, int color, int style) {
        final TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        t.setTextColor(color);
        if (style != Typeface.NORMAL) t.setTypeface(Typeface.DEFAULT, style);
        t.setEllipsize(TextUtils.TruncateAt.END);
        return t;
    }

    private TextView html(String s, float sizeSp, int color) {
        final TextView t = new TextView(this);
        t.setText(HtmlCompat.fromHtml(s, HtmlCompat.FROM_HTML_MODE_COMPACT));
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        t.setTextColor(color);
        return t;
    }

    private LinearLayout.LayoutParams marginParams(int l, int t, int r, int b) {
        final LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(l), dp(t), dp(r), dp(b));
        return p;
    }

    private int dp(float v) {
        return Design.dpi(this, v);
    }

    private static String num(long v) {
        return NumberFormat.getInstance(Locale.getDefault()).format(v);
    }
}
