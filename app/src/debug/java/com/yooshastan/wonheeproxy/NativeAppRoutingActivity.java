package com.yooshastan.wonheeproxy;

import android.app.Activity;
import android.content.*;
import android.content.pm.ResolveInfo;
import android.net.VpnService;
import android.os.Bundle;
import android.view.View;
import android.widget.*;
import java.io.InputStream;
import java.util.*;

public final class NativeAppRoutingActivity extends Activity {
    private static final int VPN=8300,IMPORT=8310,HOSTS=8320,EXPORT_RULES=8340,IMPORT_RULES=8341,EXPORT_DIAGNOSTICS=8342,EXPORT_SETTINGS=8343,IMPORT_SETTINGS=8344,EXPORT_PROFILES=8345,IMPORT_PROFILES=8346,EXPORT_HOSTS=8347;
    private static final String[] CHOICES={"Inherit","Exit A","Exit B","Block"};
    private static final int[] VALUES={NativeAppRoutingPolicy.INHERIT,0,1,-1};
    private final List<AppRow> apps=new ArrayList<>();
    private final Spinner[] categories=new Spinner[AppUseCategories.LABELS.length];
    private final Spinner[] protocols=new Spinner[NativeAppRoutingPolicy.SELECTORS.length];
    private final EditText[] overrides=new EditText[3];
    private TextView status,profiles,headline,speed,blocked,summary,sectionTitle,notice,underlayStatus;
    private Button startButton,stopButton,setupButton,topologyButton,finishDisconnectButton;
    private TextView setupStatus,connectionHelp;
    private final boolean[] profilePresent=new boolean[3];
    private boolean profileInventoryReady;
    private static final String HOME_RECONFIRM="homeNeedsConfirmation_v2", HOME_DNS="confirmedHomeDnsHosts_v1";
    private final LinearLayout[] pages=new LinearLayout[5];
    private final Button[] tabs=new Button[5];
    private ScrollView scroll;
    private int page=0;
    private final android.os.Handler ui=new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable tick=new Runnable(){public void run(){updateLive();ui.postDelayed(this,1000);}};
    private boolean readingHosts, draftReady, disconnectInProgress, returningFromVpnSettings;
    private long hostsGeneration;
    private int BG=0xfffbf7ff, INK=0xff30233e, ACCENT=0xff68449b, SURFACE=0xffefe6fa, PINK=0xfff9e0ed, MUTED=0xff62546e, CARD=0xffffffff;
    private int PRIMARY_TEXT=0xffffffff;
    private boolean darkAppearance;
    private static final String[] APPEARANCES={"Follow system","Soft light","Midnight lavender","Peach Bloom","Pearl Mint","Starlight"};
    private int appearanceChoice(){int i=draft.getInt("appearance_v1",0);return i>=0&&i<APPEARANCES.length?i:0;}
    private LinearLayout appearanceShell;
    private TextView connectionMode, tunnelOverview, tunnelImportStatus;
    private final TextView[] tunnelBadges=new TextView[3];
    private void applyAppearance(){
        int appearance=appearanceChoice();
        if(appearance==0)appearance=(getResources().getConfiguration().uiMode&android.content.res.Configuration.UI_MODE_NIGHT_MASK)==android.content.res.Configuration.UI_MODE_NIGHT_YES?2:1;
        boolean dark=appearance==2||appearance==5;
        darkAppearance=dark;
        switch(appearance){
            case 2:BG=0xff18141f;INK=0xfff3eaf9;ACCENT=0xffc5a5ee;SURFACE=0xff352943;PINK=0xff482c40;MUTED=0xffc6b7d0;CARD=0xff251e30;PRIMARY_TEXT=0xff23152e;break;
            case 3:BG=0xfffff4f2;INK=0xff593244;ACCENT=0xffa34f72;SURFACE=0xfff7ddd9;PINK=0xfff6d7e5;MUTED=0xff784653;CARD=0xfffffcfa;PRIMARY_TEXT=0xffffffff;break;
            case 4:BG=0xfff0faf7;INK=0xff244e47;ACCENT=0xff286d61;SURFACE=0xffdceee9;PINK=0xffd8e9f3;MUTED=0xff426960;CARD=0xfffcfffe;PRIMARY_TEXT=0xffffffff;break;
            case 5:BG=0xff111323;INK=0xffeef0ff;ACCENT=0xffa7b8fc;SURFACE=0xff252941;PINK=0xff3a294b;MUTED=0xffb4bbd9;CARD=0xff1b1e32;PRIMARY_TEXT=0xff171b35;break;
            default:BG=0xfffbf7ff;INK=0xff30233e;ACCENT=0xff68449b;SURFACE=0xffefe6fa;PINK=0xfff9e0ed;MUTED=0xff62546e;CARD=0xffffffff;PRIMARY_TEXT=0xffffffff;break;
        }
        getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
        getWindow().getDecorView().setSystemUiVisibility(dark?0:android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|android.view.View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
    }
    private void chooseAppearance(){
        new android.app.AlertDialog.Builder(this,darkAppearance?android.R.style.Theme_Material_Dialog_Alert:android.R.style.Theme_Material_Light_Dialog_Alert).setTitle("Appearance")
            .setSingleChoiceItems(APPEARANCES,appearanceChoice(),(d,i)->{
                d.dismiss();if(i==draft.getInt("appearance_v1",0))return;
                if(draft.edit().putInt("appearance_v1",i).commit())refreshAppearance();
                else notice.setText("Appearance preference could not be saved.");
            }).setNegativeButton("Cancel",null).show();
    }
    // Repaint existing views. Never recreate the activity, autosave routing,
    // renew LAN approval or interact with the live VPN for a cosmetic change.
    private void refreshAppearance(){
        int oldCard=CARD,oldSurface=SURFACE,oldPink=PINK,oldMuted=MUTED;
        applyAppearance();
        if(appearanceShell==null)return;
        appearanceShell.setBackgroundColor(BG);
        recolorAppearance(appearanceShell,oldCard,oldSurface,oldPink,oldMuted);
        styleInputs(appearanceShell);
        for(int i=0;i<tabs.length;i++){
            tabs[i].setBackgroundTintList(android.content.res.ColorStateList.valueOf(i==page?ACCENT:SURFACE));
            tabs[i].setTextColor(i==page?PRIMARY_TEXT:INK);
            tabs[i].setCompoundDrawablesWithIntrinsicBounds(null,navIcon(i,i==page?PRIMARY_TEXT:INK),null,null);
        }
    }
    private void recolorAppearance(View view,int oldCard,int oldSurface,int oldPink,int oldMuted){
        if(view instanceof Button&&!(view instanceof CompoundButton)){
            Button button=(Button)view;
            for(Button tab:tabs)if(tab==button)return;
            styleButton(button,button==startButton?ACCENT:SURFACE,button==startButton?PRIMARY_TEXT:INK);
        }else if(view instanceof Spinner){
            Spinner spinner=(Spinner)view;
            spinner.setPopupBackgroundDrawable(round(CARD,12));
            View selected=spinner.getSelectedView();
            if(selected instanceof TextView)((TextView)selected).setTextColor(INK);
            // Keep the existing adapter and selection. Its renderers read the current palette.
            return;
        }else{
            if(view instanceof TextView&&!(view instanceof EditText)&&!(view instanceof CheckBox)){
                TextView text=(TextView)view;
                text.setTextColor(text.getCurrentTextColor()==oldMuted?MUTED:INK);
            }
            android.graphics.drawable.Drawable bg=view.getBackground();
            if(bg instanceof android.graphics.drawable.GradientDrawable){
                android.graphics.drawable.GradientDrawable shape=(android.graphics.drawable.GradientDrawable)bg;
                android.content.res.ColorStateList colors=shape.getColor();
                if(colors!=null){
                    int color=colors.getDefaultColor();
                    if(color==oldCard)shape.setColor(CARD);
                    else if(color==oldSurface)shape.setColor(SURFACE);
                    else if(color==oldPink)shape.setColor(PINK);
                }
            }
        }
        if(view instanceof android.view.ViewGroup){
            android.view.ViewGroup group=(android.view.ViewGroup)view;
            for(int i=0;i<group.getChildCount();i++)recolorAppearance(group.getChildAt(i),oldCard,oldSurface,oldPink,oldMuted);
        }
    }
    private static final String[] SECTIONS={"Home","Tunnels","Routing","Protection","Activity"};
    private EditText homeCidr;
    private NativeLocalLanLink approvedLan;
    private String approvedLanRanges="";
    private static final String SAVED_LAN_RANGES="saved_lan_ranges_v1";
    private boolean rememberLan,trustedLan;
    private String lanRestoreReason="";
    private boolean rootExperiments(){return false;}
    private android.net.ConnectivityManager.NetworkCallback lanObserver;
    // Saved ranges are presets, not authorization. An explicit trusted-Wi-Fi
    // enrollment can authorize a fresh, independently verified manual link.
    private SortedSet<String> savedLanRanges(){
        return new TreeSet<>(draft.getStringSet(SAVED_LAN_RANGES,Collections.emptySet()));
    }
    private void clearLanApproval(){
        approvedLan=null;approvedLanRanges="";rememberLan=false;trustedLan=false;
        if(lanObserver!=null){
            try{getSystemService(android.net.ConnectivityManager.class).unregisterNetworkCallback(lanObserver);}
            catch(RuntimeException ignored){}
            lanObserver=null;
        }
    }
    private void revokeLanOnChange(android.net.ConnectivityManager.NetworkCallback observer){
        if(lanObserver==observer){clearLanApproval();if(localLanReceipt!=null)updateLive();}
    }
    private boolean observeLan(NativeLocalLanLink link,android.net.ConnectivityManager cm){
        clearLanApproval();
        android.net.ConnectivityManager.NetworkCallback observer=new android.net.ConnectivityManager.NetworkCallback(){
            @Override public void onLost(android.net.Network n){if(link.network.equals(n))revokeLanOnChange(this);}
            @Override public void onAvailable(android.net.Network n){if(!link.network.equals(n))revokeLanOnChange(this);}
            @Override public void onCapabilitiesChanged(android.net.Network n,android.net.NetworkCapabilities caps){
                if(link.network.equals(n)&&!NativeLocalLanLink.validCapabilities(caps))revokeLanOnChange(this);
            }
            @Override public void onLinkPropertiesChanged(android.net.Network n,android.net.LinkProperties lp){
                if(link.network.equals(n)&&!link.same(NativeLocalLanLink.fromProperties(n,lp)))revokeLanOnChange(this);
            }
        };
        try{
            cm.registerNetworkCallback(new android.net.NetworkRequest.Builder()
                .addTransportType(android.net.NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),observer,ui);
            lanObserver=observer;
            if(!link.same(NativeLocalLanLink.unique(cm))){clearLanApproval();return false;}
            return true;
        }catch(RuntimeException e){clearLanApproval();return false;}
    }
    // This is draft eligibility only, not authority to enable direct sockets.
    // Settings.Secure VPN keys are not a reliable public Activity API.
    // The VpnService independently checks both live Android switches at startup,
    // after capture, and at each socket/proof gate. Never infer them here.
    private boolean manualLanDraftEligible(){
        return !rootGuardSelected()&&allApps.isChecked();
    }
    // Only explicit Connect invokes this. Saving lockdown, offline review,
    // Android startup and tunnel recovery must never restore a saved grant.
    private void restoreTrustedLanForManualConnect(){
        lanRestoreReason="";
        if(approvedLan!=null||!NativeTrustedLan.saved(this))return;
        if(!manualLanDraftEligible()){lanRestoreReason="Manual Standard all-app mode required";return;}
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        NativeLocalLanLink link=NativeLocalLanLink.unique(cm);
        NativeTrustedLan.Match match=NativeTrustedLan.check(this,link);
        String ranges=match.range;
        if(ranges==null){lanRestoreReason=match.reason;return;}
        try{
            new NativeLocalLanPolicy.Scope(link.network.getNetworkHandle(),1,ranges,link.ranges,home.isChecked()?homeCidr.getText().toString().trim():"");
            if(!observeLan(link,cm)){lanRestoreReason="Wi-Fi observer or link unavailable";return;}
            approvedLan=link;approvedLanRanges=ranges;rememberLan=true;trustedLan=true;
        }catch(RuntimeException e){clearLanApproval();lanRestoreReason="Saved range invalid or overlaps Home";}
    }
    @Override protected void onDestroy(){clearLanApproval();super.onDestroy();}
    private TextView localLanReceipt;
    private Button forgetTrustedLanButton;
    private Button localLanButton;
    private CheckBox home,allApps,singleExit;
    private Spinner fallback,dnsProvider,dnsRole,dnsMode,dnsAlternate,networkPreference,bootstrapOption,dnsStrategy;
    private CheckBox hostsEnabled,blockExternal853,autoRecovery,rootLocalDiscovery;
    private Spinner protectionMode;
    private static final int PROTECT_OFF=0,PROTECT_DNS=1,PROTECT_WIFI=2,PROTECT_STRICT=3;
    private static final String[] PROTECTION_MODES={"Standard · no root guard","Enhanced · DNS / IPv6 guard","Enhanced · DNS / IPv6 + Wi-Fi recovery","Enhanced · Strict IP"};
    private TextView rootGuardStatus,peerDetailsStatus,validationStatus,lockdownStatus,bootAuditStatus,recoveryMonitorStatus;
    private Button rootRecoverButton,rootInspectButton,rootRebootButton,lockdownSave,lockdownForget;
    private volatile boolean rootRecoveryBusy;
    private boolean guidedSelection;
    private Button guidedProtectionHome,guidedProtectionButton,homeRetry,prepareUpdateHome,prepareUpdateProtection,everydayButton;
    private TextView homeHealth,maintenanceStatus,webTestStatus;
    private Button webTestButton;
    private final TextView[] profileReceipts=new TextView[3];
    private final String[] profileIdentities=new String[3],profileLabels=new String[3];
    private final Button[] profileRename=new Button[3];
    private volatile boolean archiveBusy;
    private String maintenanceReceipt="No update preparation performed";
    private TextView guidedStatusHome,guidedStatus;
    private TextView hostsStatus,dnsHealth,dnsPending;
    private Button dnsTestButton,functionalTestButton;
    private TextView functionalStatus;
    private android.content.SharedPreferences draft;
    private static final String CONFIRMED_HOME="confirmedHomeCidr_v1";
    private static final class AppRow {
        final String pkg;final CheckBox selected;final Spinner category,role;final int suggested;
        AppRow(String p,CheckBox s,Spinner c,Spinner r,int suggestion){pkg=p;selected=s;category=c;role=r;suggested=suggestion;}
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        draft=getSharedPreferences("native_app_route_draft_v1",MODE_PRIVATE);
        applyAppearance();
        LinearLayout shell=new LinearLayout(this);appearanceShell=shell;
        // Wonhee owns its palette; Android automatic force-dark must not transform it again.
        if(android.os.Build.VERSION.SDK_INT>=29){shell.setForceDarkAllowed(false);getWindow().getDecorView().setForceDarkAllowed(false);}
        shell.setOrientation(LinearLayout.VERTICAL);shell.setBackgroundColor(BG);
        shell.setFitsSystemWindows(true);
        LinearLayout header=new LinearLayout(this);header.setOrientation(LinearLayout.VERTICAL);header.setPadding(dp(18),dp(12),dp(18),dp(6));shell.addView(header);
        TextView brand=label(header,"wonhee  ✦",26);brand.setTypeface(null,android.graphics.Typeface.BOLD);
        String installedVersion="Version unavailable";
        try{installedVersion=getPackageManager().getPackageInfo(getPackageName(),0).versionName;}catch(android.content.pm.PackageManager.NameNotFoundException ignored){}
        label(header,"WONHEE VPN  ·  "+installedVersion,12);
        LinearLayout nav=new LinearLayout(this);nav.setOrientation(LinearLayout.HORIZONTAL);nav.setPadding(dp(8),dp(4),dp(8),dp(8));
        for(int i=0;i<tabs.length;i++){
            final int at=i;Button t=new Button(this);t.setAllCaps(false);t.setText(i==3?"Protect":SECTIONS[i]);t.setContentDescription(SECTIONS[i]);t.setSingleLine(true);t.setCompoundDrawablePadding(dp(2));t.setAutoSizeTextTypeUniformWithConfiguration(10,13,1,android.util.TypedValue.COMPLEX_UNIT_SP);t.setMinWidth(0);t.setMinimumWidth(0);t.setPadding(dp(2),0,dp(2),0);t.setBackground(round(SURFACE,14));
            t.setOnClickListener(v->showPage(at));LinearLayout.LayoutParams navParams=new LinearLayout.LayoutParams(0,dp(60),1);navParams.setMargins(dp(2),0,dp(2),0);nav.addView(t,navParams);tabs[i]=t;
        }
        scroll=new ScrollView(this);scroll.setFillViewport(true);shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));shell.addView(nav);
        android.widget.FrameLayout holder=new android.widget.FrameLayout(this);scroll.addView(holder);
        for(int i=0;i<pages.length;i++){
            LinearLayout v=new LinearLayout(this);v.setOrientation(LinearLayout.VERTICAL);v.setPadding(dp(16),dp(12),dp(16),dp(24));pages[i]=v;holder.addView(v,new android.widget.FrameLayout.LayoutParams(-1,-2));
        }
        LinearLayout root=pages[0];
        LinearLayout dashboard=panel(root,CARD);
        connectionMode=label(dashboard,"STANDARD · NEXT CONNECTION",12);connectionMode.setGravity(android.view.Gravity.CENTER);
        headline=label(dashboard,"Disconnected",28);headline.setGravity(android.view.Gravity.CENTER);headline.setTypeface(null,android.graphics.Typeface.BOLD);headline.setPadding(dp(14),dp(16),dp(14),dp(8));headline.setBackground(round(SURFACE,18));
        tunnelOverview=label(dashboard,"Tunnel status · not connected",15);
        LinearLayout peerCards=new LinearLayout(this);peerCards.setOrientation(LinearLayout.HORIZONTAL);dashboard.addView(peerCards);
        for(int i=0;i<3;i++){
            TextView badge=new TextView(this);badge.setTextColor(INK);badge.setTextSize(12);badge.setGravity(android.view.Gravity.CENTER);badge.setPadding(dp(5),dp(10),dp(5),dp(10));badge.setBackground(round(SURFACE,14));
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.setMargins(dp(2),dp(2),dp(2),dp(4));peerCards.addView(badge,lp);badge.setVisibility(View.GONE);tunnelBadges[i]=badge;
        }
        underlayStatus=label(dashboard,"Physical connection · disconnected",14);
        speed=label(dashboard,"↓ 0 B/s   ↑ 0 B/s",20);speed.setPadding(dp(12),dp(12),dp(12),dp(8));
        blocked=label(dashboard,"Blocked DNS · 0",17);blocked.setPadding(dp(12),dp(8),dp(12),dp(12));blocked.setBackground(round(PINK,14));
        setupStatus=label(dashboard,"Checking setup…",15);
        setupButton=button(dashboard,"Review setup",this::guidedConnection);
        startButton=button(dashboard,"Connect",this::connectFromDashboard);styleButton(startButton,ACCENT,PRIMARY_TEXT);startButton.setMinHeight(dp(64));
        stopButton=button(dashboard,"Disconnect",this::disconnectFromDashboard);stopButton.setMinHeight(dp(64));
        finishDisconnectButton=button(dashboard,"Finish disconnect",this::finishDisconnect);
        finishDisconnectButton.setVisibility(View.GONE);
        notice=label(root,"",14);
        connectionHelp=label(root,"",15);connectionHelp.setBackground(round(PINK,14));connectionHelp.setPadding(dp(12),dp(8),dp(12),dp(8));connectionHelp.setVisibility(View.GONE);
        button(root,"Verify saved profiles",this::showProfileAudit);
        button(root,rootExperiments()?"Protection mode · Standard / Enhanced":"Protection settings",()->showPage(3));
        LinearLayout quickProtection=fold(root,"Persistent protection & connection details");
        guidedStatusHome=label(quickProtection,"Persistent protection · setup",14);
        homeHealth=label(quickProtection,"Connection health · awaiting evidence",14);
        homeHealth.setPadding(dp(12),dp(10),dp(12),dp(10));homeHealth.setBackground(round(SURFACE,14));
        webTestStatus=label(quickProtection,"Protected internet check · not tested",13);
        webTestButton=button(quickProtection,"Check protected internet",()->new android.app.AlertDialog.Builder(this).setTitle("Check protected internet?").setMessage("Sends a fixed DNS query and authenticated HTTPS request to connectivitycheck.gstatic.com through each configured active DNS exit, only with a verified root guard. Does not change Android Wi-Fi validation, routing, or lockdown. No direct fallback.").setPositiveButton("Check",(d,b)->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.WEB_TEST))).setNegativeButton("Cancel",null).show());
        homeRetry=button(quickProtection,"Retry saved persistent connection",this::retryPersistentConnection);
        guidedProtectionHome=button(quickProtection,"Set up persistent protection",this::guidePersistentProtection);
        LinearLayout homeTools=fold(root,"Settings, backup & maintenance");
        button(homeTools,"Appearance",this::chooseAppearance);
        prepareUpdateHome=button(homeTools,"Prepare for update",()->{if(rootExperiments())prepareForUpdate();else prepareStockUpdate();});
        button(homeTools,"Back up settings",this::requestSettingsExport);
        button(homeTools,"Restore settings",this::requestSettingsImport);
        if(rootExperiments())button(homeTools,"Prepare stock Android update",this::prepareStockUpdate);
        button(homeTools,"Export encrypted tunnel profiles",()->requestProfileArchive(true));
        button(homeTools,"Restore encrypted tunnel profiles",()->requestProfileArchive(false));
        button(homeTools,"Export tracker list",this::requestHostsExport);
        button(homeTools,"Import tracker list",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),HOSTS));
        maintenanceStatus=label(homeTools,maintenanceReceipt,13);
        summary=label(root,"",15);
        label(homeTools,"Choose capture in Routing. Private DNS must remain OFF. Protection availability depends on selected mode.",13);
        button(homeTools,"Enable traffic notification",()->{if(android.os.Build.VERSION.SDK_INT>=33&&checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},8330);else notice.setText("Notification permission already available.");});
        root=pages[1];
        label(root,"Your connections",23);
        label(root,"Bring your own WireGuard profiles. Connect one exit, two exits, or two exits plus Home.",13);
        label(root,"1 · Choose your connection",18);
        topologyButton=button(root,"Choose connection type",this::chooseTopology);
        label(root,"2 · Import your encrypted WireGuard profiles",18);
        label(root,"Profiles are saved encrypted; connection type selects which ones are used.",13);
        profiles=label(root,"",14);
        tunnelImportStatus=label(root,"",14);
        button(root,"Verify saved profiles",this::showProfileAudit);
        for(int i=0;i<3;i++){
            final int slot=i;
            LinearLayout tunnelCard=panel(root,CARD);
            label(tunnelCard,NativePeerProfiles.SLOTS[i],18);
            label(tunnelCard,i==0?"Primary internet connection":i==1?"Separate internet connection":"Your private network or self-hosted services",13);
            profileReceipts[i]=label(tunnelCard,"Checking encrypted profile…",14);
            profileRename[i]=button(tunnelCard,"Name saved profile",()->renameProfile(slot));
            button(tunnelCard,"Import or replace profile",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),IMPORT+slot));
            EditText ip=new EditText(this);ip.setSingleLine(true);ip.setSaveEnabled(false);ip.setHint("Hostname only: numeric override; blank = secure DNS");ip.setText(draft.getString("endpointOverride"+i,""));overrides[i]=ip;LinearLayout endpointOptions=fold(tunnelCard,"Advanced endpoint override");endpointOptions.addView(ip);
        }
        
        // Keep legacy preference/intent representation, but do not expose
        // conflicting independent checkboxes to customers.
        singleExit=new CheckBox(this);singleExit.setChecked(draft.getBoolean("singleExit",!draft.contains("home")));singleExit.setVisibility(View.GONE);root.addView(singleExit);
        home=new CheckBox(this);home.setChecked(draft.getBoolean("home",false));home.setVisibility(View.GONE);root.addView(home);
        label(root,"3 · Home networks (only needed for A + B + Home)",18);
        homeCidr=new EditText(this);homeCidr.setSingleLine(false);homeCidr.setSaveEnabled(false);homeCidr.setHint("No confirmed Home networks");homeCidr.setText(restoreHomeSelection());homeCidr.setKeyListener(null);homeCidr.setFocusable(false);homeCidr.setContentDescription("Home network review; use Configure your home network to edit");root.addView(homeCidr);
        button(root,"Configure your home network",this::pickHomeRoute);
        label(root,"Choose private IPv4 destinations for Home. Imported profiles stay unchanged.",13);
        label(root,"Default Internet exit",15);fallback=spinner(root,new String[]{"Exit A","Exit B"},draft.getInt("default",0));
        LinearLayout tunnelRoot=root;root=fold(tunnelRoot,"Advanced connection & peer health");
        label(root,"Secure endpoint bootstrap (before VPN)",15);
        bootstrapOption=spinner(root,NativeEndpointBootstrap.OPTIONS,draft.getInt("bootstrapOption",0));
        label(root,"Secure hostname lookup before connecting. No automatic fallback.",13);
        label(fold(root,"Endpoint lookup details"),"Cloudflare DoH is the tested default. Overrides are numeric addresses for hostname profiles only. Re-import a numeric endpoint profile to change its address.",13);
        label(root,"Physical connection preference",15);
        networkPreference=spinner(root,NativeUnderlayPolicy.LABELS,draft.getInt("networkPreference",NativeUnderlayPolicy.WIFI_FIRST));
        label(root,"Prefer a network and recover through an eligible alternative.",13);
        label(fold(root,"Network recovery details"),"Changes apply next Connect. Automatic recovery is required for migration. A verified Android lockdown session may try an eligible unvalidated network; authenticated handshakes are required. Prefer Wi-Fi returns after a stable selection and cooldown. Alternate trials have a 15-second budget; failures prefer the prior eligible link. Android best available does not guarantee Wi-Fi return.",13);
        label(root,"Live peer evidence",18);
        peerDetailsStatus=label(root,"Not active",14);
        label(root,"Internet exits must authenticate. Unavailable Home traffic stays blocked.",13);
        label(fold(root,"Reading peer evidence"),"Home can authenticate later on its existing peer. Handshake age and encrypted byte counters do not prove app reachability. Controlled recovery tries the current eligible network first.",13);
        root=tunnelRoot;
        button(root,"Save & return home",()->{try{confirmHomeSelection();save();showPage(0);}catch(Exception e){new android.app.AlertDialog.Builder(this).setMessage(preflightReason(e)).setPositiveButton("OK",null).show();}});
        root=pages[3];
        label(root,"Protection",23);
        label(root,rootExperiments()?"Standard works on ordinary Android phones. Enhanced adds optional root firewall controls. Persistent protection is configured separately in Android.":"Standard Mode works without root. Persistent protection is configured separately in Android.",14);
        label(root,"Persistent protection",18);
        guidedStatus=label(root,"Set up Android lockdown and recovery for your chosen protection mode.",14);
        guidedProtectionButton=button(root,"Set up persistent protection",this::guidePersistentProtection);
        everydayButton=button(root,"Use Standard Mode (no root guard)",this::chooseEverydayVpn);
        prepareUpdateProtection=button(root,"Prepare for update",()->{if(rootExperiments())prepareForUpdate();else prepareStockUpdate();});
        button(root,"Android VPN settings",()->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)));
        button(root,"Retry Android lockdown connection",this::retryPersistentConnection);
        label(root,"Stop Wonhee before changing Android lockdown. Changing it during a connection can replace the VPN network. Save persistent protection, then enable both Android VPN switches before retrying.",14);
        LinearLayout protectionRoot=root;
        root=fold(protectionRoot,rootExperiments()?"Protection modes & firewall":"Connection recovery");
        label(root,"Advanced protection and diagnostics",18);
        label(root,"Managed DNS is encrypted; captured IPv6 is blocked. App-owned DoH is not intercepted.",13);
        label(fold(root,"DNS and protection limits"),"Local UDP and TCP DNS use the configured authenticated transport without fallback. DoT and QUIC reuse connections. For persistent protection, enable Android Always-on and Block connections without VPN.",13);
        autoRecovery=new CheckBox(this);autoRecovery.setText("Recover tunnels automatically while VPN remains established");autoRecovery.setChecked(draft.getBoolean("autoRecovery",true));root.addView(autoRecovery);
        label(root,"Recovery holds captured traffic while retrying, up to five attempts. Android revocation or termination can remove protection.",13);
        if(rootExperiments())label(root,"Operating mode · Standard or Enhanced",18);
        // Preserve the existing draft and service intent keys. Strict wins if
        // a legacy draft had conflicting selections; never auto-start VPN.
        int previousMode=draft.getBoolean("strictIpGuard",false)?PROTECT_STRICT:
            draft.getBoolean("validationCompat",false)?PROTECT_WIFI:
            draft.getBoolean("rootEgressGuard",false)?PROTECT_DNS:PROTECT_OFF;
        protectionMode=spinner(root,rootExperiments()?PROTECTION_MODES:new String[]{PROTECTION_MODES[0]},rootExperiments()?previousMode:PROTECT_OFF);
        if(rootExperiments())label(root,"VPN only: no root firewall. DNS / IPv6: block direct DNS and IPv6; other direct IPv4 is unchanged. Wi-Fi recovery: same guard plus the narrow encrypted validation bridge (requires Strict DNS). Strict IP: also deny other direct IPv4; intended for cellular crash-survival tests, not Wi-Fi compatibility. All root modes require all-app capture. Changes apply on next Start.",13);
        rootLocalDiscovery=new CheckBox(this);rootLocalDiscovery.setText("Allow direct mDNS and SSDP discovery");rootLocalDiscovery.setChecked(discoveryAllowed()&&draft.getBoolean("rootLocalDiscovery",false));rootLocalDiscovery.setEnabled(discoveryAllowed());root.addView(rootLocalDiscovery);if(!rootExperiments()){protectionMode.setVisibility(View.GONE);rootLocalDiscovery.setVisibility(View.GONE);}
        if(rootExperiments())label(root,"Strict mode excludes discovery and the validation bridge. Wi-Fi validation, LAN access and carrier calling may fail. Root rules install after VPN establishment; a crash, reboot or firewall reload may leave protection missing or incomplete. For persistent app blocking, separately opt into Android lockdown below. Stale firewall proof pauses forwarding until a fresh audit; an audit failure or timeout holds captured apps until Stop. Stop or use exact-owned offline recovery to restore networking. AFWall+ rules are not modified.",13);
        if(rootExperiments())label(root,"Wi-Fi recovery uses the three known validation names through verified encrypted Exit A, including while on cellular. Android still performs genuine connectivity checks. No direct DNS fallback. IPv6 NAT is not available on every kernel; the bridge then handles IPv4 only and Wi-Fi validation may still fail. Android validation and authenticated tunnel health are separate; a warning does not prove that VPN traffic stopped.",13);
        if(rootExperiments())label(root,"DNS ownership audit: root guard counts blocked port 53 packets by IPv4/IPv6 and Wi-Fi socket UID (1051 DNS resolver, 1073 NetworkStack, root, system, other/unmatched); non-Wi-Fi drops are separate. NAT counters describe matching new connections, not DNS query counts. No new DNS exceptions. IPv4 NAT is required; IPv6 NAT is capability-checked before capture. Missing IPv6 NAT retains IPv6 DNS blocking. The bridge can use verified Exit A on cellular while Wi-Fi reconnects; it pauses during peer recovery or an Exit A hold.",13);
        if(rootExperiments()||NativeEgressGuard.pending(this)){
        validationStatus=label(root,"Validation bridge · off",14);
        rootGuardStatus=label(root,"Root guard · not active",14);
        rootInspectButton=button(root,"Inspect owned guard (offline)",()->{
            if(rootRecoveryBusy||NativeAppRoutingService.running())return;
            rootRecoveryBusy=true;updateLive();
            new Thread(()->{
                String msg;
                try{msg=NativeEgressGuard.inspectOffline(this);}
                catch(Exception e){msg="Guard inspection unconfirmed; no changes made; journal retained";}
                final String result=msg;
                runOnUiThread(()->{rootRecoveryBusy=false;updateLive();new android.app.AlertDialog.Builder(this).setTitle("Owned guard inspection").setMessage(result).setPositiveButton("OK",null).show();});
            }).start();
        });
        rootRecoverButton=button(root,"Recover owned root guard (offline)",this::finishDisconnect);
        rootRebootButton=button(root,"Check previous guard after reboot",()->{
            if(rootRecoveryBusy||NativeAppRoutingService.running()||!NativeEgressGuard.rebootCheckAvailable(this))return;
            new android.app.AlertDialog.Builder(this).setTitle("Check old guard without changing firewall?")
                .setMessage("Only if a later boot is confirmed and every owned rule is absent will the old journal be acknowledged. This does not enable protection or start VPN.")
                .setPositiveButton("Check",(d,b)->{
                    rootRecoveryBusy=true;updateLive();
                    new Thread(()->{
                        String msg;
                        try{msg=NativeEgressGuard.acknowledgeReboot(this);}
                        catch(Exception e){msg="Reboot check refused or unconfirmed; journal retained. Inspect before explicit recovery.";}
                        final String result=msg;
                        runOnUiThread(()->{rootRecoveryBusy=false;notice.setText(result);updateLive();});
                    }).start();
                }).setNegativeButton("Cancel",null).show();
        });
        }
        root=fold(protectionRoot,"Startup, recovery & Android lockdown");
        label(root,"Persistent protection · Android Always-on",18);
        label(root,"Save an all-app configuration with recovery enabled, then enable both Android VPN switches. Networking may be blocked until unlock and authentication.",13);
        label(fold(root,"Lockdown limitations and stopping"),"Enable Always-on VPN and Block connections without VPN in Android. Provider traffic, system exemptions and rooted traffic are outside a universal lockdown guarantee. To release networking, disable both switches, then Stop or recover any retained legacy rules.",13);
        lockdownStatus=label(root,"Saved startup configuration · none",14);
        bootAuditStatus=label(root,"Automatic startup receipt · none",13);
        lockdownSave=button(root,"Save configuration for Android lockdown",()->{
            if(NativeAppRoutingService.running())return;
            try{
                clearLanApproval();
                Intent config=makeIntent();
                if(!NativeLockdownSnapshot.eligible(config))throw new IllegalArgumentException();
                confirmHomeSelection();save();
                NativeLockdownSnapshot.save(this,config);
                NativeRecoveryMonitor.disable(this);
                new android.app.AlertDialog.Builder(this).setTitle("Standard startup configuration saved")
                    .setMessage("Open Android VPN settings and enable Always-on VPN plus Block connections without VPN for Wonhee. This app will not enable either automatically. Keep a way to reach Settings offline.")
                    .setPositiveButton("VPN settings",(d,b)->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS))).setNegativeButton("Later",null).show();
                updateLive();
            }catch(Exception e){new android.app.AlertDialog.Builder(this).setMessage("Save refused. Stop VPN, resolve any retained guard, select Standard, all apps and automatic recovery, and check all profiles.").setPositiveButton("OK",null).show();}
        });
        lockdownForget=button(root,"Forget saved lockdown configuration",()->{
            if(NativeAppRoutingService.running())return;
            new android.app.AlertDialog.Builder(this).setTitle("Forget startup configuration?").setMessage("Disable Android Always-on and Block connections without VPN first. Forgetting a configuration does not change Android settings; networking can remain blocked.")
                .setPositiveButton("Forget",(d,b)->{NativeRecoveryMonitor.disable(this);NativeLockdownSnapshot.forget(this);updateLive();}).setNegativeButton("Cancel",null).show();
        });
        button(root,"Retry saved lockdown connection",this::retryPersistentConnection);
        button(root,"Open Android VPN settings",()->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)));
        label(root,"Background recovery monitor",18);
        label(root,"Optional checks after verified lockdown can request a missing VPN service up to three times.",13);
        label(fold(root,"Recovery monitor limits"),"Android may delay or deny alarms and starts. Requires saved eligible configuration, verified lockdown, unlock and consent. Does not bypass force-stop or restart a blocked service automatically. Other failures stay held for inspection.",13);
        recoveryMonitorStatus=label(root,NativeRecoveryMonitor.summary(this),13);
        button(root,"Enable / reset recovery monitor",()->{
            if(!NativeLockdownSnapshot.present(this)){new android.app.AlertDialog.Builder(this).setMessage("Save an Android lockdown configuration first.").setPositiveButton("OK",null).show();return;}
            NativeRecoveryMonitor.enable(this);updateLive();
        });
        button(root,"Disable recovery monitor",()->{NativeRecoveryMonitor.disable(this);updateLive();});
        button(root,"Open battery optimization settings",()->startActivity(new Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)));
        root=protectionRoot;
        label(root,"Encrypted DNS",20);
        label(root,"Encrypted DNS protocol",14);
        dnsMode=spinner(root,NativeDnsTransportPolicy.LABELS,draft.getInt("dnsMode",0));
        label(root,"Choose a supported provider and transport. No plaintext fallback.",13);
        label(fold(root,"Supported DNS transports"),"DoT: all four providers. DoQ: Quad9 or AdGuard. DoH3: Cloudflare, Quad9 or AdGuard (experimental). Unsupported combinations are refused. Endpoint bootstrap is configured in Tunnels.",13);
        label(root,"Encrypted DNS provider",14);
        dnsProvider=spinner(root,NativeProtectedDnsRelay.NAMES,draft.getInt("dnsProvider",0));
        label(root,"Managed DNS routing",14);
        dnsStrategy=spinner(root,new String[]{"Global · one DNS exit","Follow app/DNS rules · shared resolver exit","Strict · deny unattributed DNS"},draft.getInt("dnsStrategy",0));
        label(root,"Follow uses app routing; Strict blocks unattributed DNS and may disrupt apps.",13);
        label(fold(root,"DNS routing explained"),"Global uses one DNS exit. Follow honors active app or explicit DNS port routes, using the shared exit for unattributed requests. Strict drops unattributed requests. Split modes keep separate encrypted caches and connections per exit. No failover.",13);
        label(root,"Global / shared resolver exit (unused in Strict)",14);
        dnsRole=spinner(root,new String[]{"Exit A","Exit B"},draft.getInt("dnsRole",0));
        label(root,"Provider address",14);
        dnsAlternate=spinner(root,new String[]{"Primary address","Secondary address"},draft.getInt("dnsAlternate",0));
        label(root,"Selections below are for the next Start. No automatic provider, address, exit or protocol fallback.",13);
        dnsPending=label(root,"Configured DNS · not active",14);
        dnsHealth=label(root,"DNS health · not active",14);
        root=fold(protectionRoot,"Advanced DNS tests");
        dnsTestButton=button(root,"Test active DNS provider",()->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.DNS_TEST)));
        label(root,"Tests example.com through each active non-held encrypted DNS relay without using cache or HOSTS. Does not apply draft settings. Start the desired configuration first.",13);
        functionalTestButton=button(root,"Test TCP DNS and HOSTS",()->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.DNS_FUNCTIONAL_TEST)));
        functionalStatus=label(root,"Functional DNS test · not active",14);
        label(root,"Uses the active VPN virtual TCP resolver on each non-held DNS exit, a local HOSTS entry and a fixed public test name. No direct DNS or transport fallback. Public answer may use cache.",13);
        root=protectionRoot;
        label(root,"Tracker & ad blocking",20);
        blockExternal853=new CheckBox(this);blockExternal853.setText("Block app-owned TCP/UDP port 853");blockExternal853.setChecked(draft.getBoolean("blockExternal853",true));root.addView(blockExternal853);
        hostsEnabled=new CheckBox(this);hostsEnabled.setText("Enable imported hosts filtering");hostsEnabled.setChecked(draft.getBoolean("hostsEnabled",false));root.addView(hostsEnabled);
        hostsStatus=label(root,"",14);
        button(root,"Import HOSTS / domain list",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),HOSTS));
        button(root,"Restore previous hosts list",()->new Thread(()->{
            try{RootBlocklistStore.restorePrevious(getFilesDir());runOnUiThread(this::refresh);}
            catch(Exception e){runOnUiThread(()->hostsStatus.setText("Restore refused: no valid previous list"));}
        },"WonheeHostsRestore").start());
        button(root,"Save & return home",()->{try{confirmHomeSelection();save();showPage(0);}catch(Exception e){new android.app.AlertDialog.Builder(this).setMessage(preflightReason(e)).setPositiveButton("OK",null).show();}});
        root=pages[2];
        label(root,"Routing",23);
        label(root,"Choose which apps use the VPN and where their traffic goes. Changes apply to your next connection.",14);
        allApps=new CheckBox(this);allApps.setText("Capture all apps in this Android user");allApps.setChecked(draft.getBoolean("allApps",!draft.contains("home")));root.addView(allApps);
        allApps.setOnCheckedChangeListener((v,on)->{if(guidedSelection)return;if(on)new android.app.AlertDialog.Builder(this).setTitle("All-app capture").setMessage("All app traffic in this Android user is captured after VPN startup. Unknown owners, conflicting shared UIDs, unsupported protocols and IPv6 are blocked. Some system or LAN services may stop working. Stop restores normal networking. Not an always-on kill switch.").setPositiveButton("Use all-app capture",(d,b)->autoSave()).setNegativeButton("Keep selected apps",(d,b)->allApps.setChecked(false)).setOnCancelListener(d->allApps.setChecked(false)).show();else autoSave();});
        label(root,"Local network access",18);
        localLanReceipt=label(root,"Off · approve the current Wi-Fi for the next manual connection",14);
        localLanButton=button(root,"Allow local network access",this::chooseLocalLan);
        label(root,"Direct IPv4 access to approved devices. Remember one secured Wi-Fi for future manual connects. Off during lockdown.",13);
        label(fold(root,"How LAN approval works"),"Separate from remote Home. Remembering a Wi-Fi requires optional precise location permission to recognize the secured network and access point; only a private fingerprint and range stay on this device. Network recognition is not cryptographic device authentication. A fresh identity and live link check is required before LAN access. During a manually started VPN session, remembered Wi-Fi can be restored after returning to the same approved access point. Android may display a location-use indicator; no location updates or tracking. No local DNS, discovery or IPv6. Never enabled in Android lockdown or system-started VPN.",13);
        forgetTrustedLanButton=button(root,"Forget remembered Wi-Fi",()->{
            if(NativeAppRoutingService.running())return;
            new android.app.AlertDialog.Builder(this).setMessage("Remove remembered Wi-Fi authorization? Saved range presets are kept.")
                .setPositiveButton("Forget",(d,b)->{if(NativeTrustedLan.forget(this)){clearLanApproval();updateLive();}})
                .setNegativeButton("Cancel",null).show();
        });
        label(root,"Default Internet exit · change in Tunnels",14);
        LinearLayout routingBackup=fold(root,"Back up or restore routing rules");
        button(routingBackup,"Export routing rules (JSON)",()->{save();startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/json").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"wonhee-routing-v1.json"),EXPORT_RULES);});
        button(routingBackup,"Import routing rules (JSON)",()->new android.app.AlertDialog.Builder(this).setTitle("Restore routing rules?").setMessage("Replaces saved routing choices. Tunnel credentials and DNS settings are not included. Active VPN rules stay unchanged until the next Start.").setPositiveButton("Choose file",(d,b)->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),IMPORT_RULES)).setNegativeButton("Cancel",null).show());
        LinearLayout routingRoot=root;
        root=fold(routingRoot,"Category routes");
        label(root,"Categories",18);
        label(root,"Assign categories to either exit, inherit, or block. Blocks win, then authorized Home destinations.",13);
        for(int i=0;i<categories.length;i++){
            label(root,AppUseCategories.LABELS[i],14);categories[i]=spinner(root,CHOICES,draft.getInt("cat"+i,0));
        }
        root=fold(routingRoot,"Protocol overrides");
        label(root,"Protocol overrides",18);
        label(root,"Public TCP/UDP port rules override app and category routes. Explicit blocks and managed DNS policy take priority.",13);
        label(fold(root,"About port rules"),"Port names are hints, not protocol detection. Managed DNS follows the Protection routing strategy.",13);
        for(int i=0;i<protocols.length;i++){
            label(root,NativeAppRoutingPolicy.SELECTOR_NAMES[i],14);protocols[i]=spinner(root,CHOICES,draft.getInt("proto"+i,0));
        }
        root=routingRoot;
        label(root,"Installed applications",18);
        label(root,"Select apps only in limited capture mode. Edit categories or exits in Routing preferences. Changes apply next Connect.",13);
        LinearLayout appTools=fold(root,"App selection tools");
        button(appTools,"Use recommended all-app capture",()->{if(!allApps.isChecked())allApps.setChecked(true);});
        button(appTools,"Clear selected apps",()->{for(AppRow a:apps)a.selected.setChecked(false);});
        button(appTools,"Reset categories to automatic suggestions",()->new android.app.AlertDialog.Builder(this).setTitle("Reset app categories?").setMessage("Replaces manual category choices for visible apps; individual exit overrides are retained.").setPositiveButton("Reset",(d,b)->{for(AppRow a:apps)try{android.content.pm.ApplicationInfo info=getPackageManager().getApplicationInfo(a.pkg,0);a.category.setSelection(NativeAppCategorySuggestions.suggest(a.pkg,info.category,(info.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)!=0));}catch(Exception ignored){}}).setNegativeButton("Cancel",null).show());
        EditText filter=new EditText(this);filter.setSingleLine(true);filter.setHint("Search installed apps");root.addView(filter);
        button(root,"Assign matching apps…",()->bulkAssign(filter.getText().toString()));
        LinearLayout appList=new LinearLayout(this);appList.setOrientation(LinearLayout.VERTICAL);root.addView(appList);
        final Map<View,String> searchRows=new LinkedHashMap<>();
        List<ResolveInfo> visible=getPackageManager().queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0);
        visible.sort(Comparator.comparing(r->r.loadLabel(getPackageManager()).toString(),String.CASE_INSENSITIVE_ORDER));
        Set<String> seen=new HashSet<>();
        for(ResolveInfo r:visible){
            if(r.activityInfo==null)continue;String pkg=r.activityInfo.packageName;
            if(pkg.equals(getPackageName())||!AppUseCategories.validPackageName(pkg)||!seen.add(pkg))continue;
            CheckBox selected=new CheckBox(this);selected.setText(r.loadLabel(getPackageManager()));selected.setContentDescription(r.loadLabel(getPackageManager())+" "+pkg);
            selected.setChecked(draft.getBoolean("selected:"+pkg,false));
            LinearLayout appCard=panel(appList,CARD);appCard.addView(selected);searchRows.put(appCard,(selected.getText().toString()+" "+pkg).toLowerCase(Locale.ROOT));
            LinearLayout detail=new LinearLayout(this);detail.setOrientation(LinearLayout.VERTICAL);
            label(detail,pkg,12);
            int suggested=NativeAppCategorySuggestions.suggest(pkg,r.activityInfo.applicationInfo.category,(r.activityInfo.applicationInfo.flags&android.content.pm.ApplicationInfo.FLAG_SYSTEM)!=0);
            label(detail,"Category (suggested: "+AppUseCategories.label(suggested)+")",13);Spinner category=spinner(detail,AppUseCategories.LABELS,draft.getInt("category:"+pkg,suggested));
            label(detail,"Individual exit override",13);Spinner role=spinner(detail,CHOICES,draft.getInt("role:"+pkg,0));
            button(detail,"Inspect active routing",()->{
                String evidence;
                try{evidence=NativeAppRoutingService.inspectUid(getPackageManager().getApplicationInfo(pkg,0).uid);}
                catch(Exception e){evidence="UID lookup unavailable";}
                new android.app.AlertDialog.Builder(this).setTitle("Routing evidence")
                    .setMessage(pkg+"\nSaved category: "+AppUseCategories.label(category.getSelectedItemPosition())
                    +"\nSaved override: "+CHOICES[role.getSelectedItemPosition()]+"\n\n"+evidence
                    +"\n\nSaved choices may differ from the running session. Observations count admitted, unexpired tuples, not successful requests. Shared UID evidence can include multiple packages; no tuples does not prove blocking. Private Home routes and protocol rules can override the public exit.")
                    .setPositiveButton("Close",null).show();
            });
            Button expand=button(appCard,"Routing preferences  +",()->{});
            appCard.addView(detail);detail.setVisibility(View.GONE);
            expand.setContentDescription("Routing preferences for "+selected.getText()+", collapsed");
            expand.setOnClickListener(v->{boolean open=detail.getVisibility()!=View.VISIBLE;detail.setVisibility(open?View.VISIBLE:View.GONE);expand.setText("Routing preferences"+(open?"  −":"  +"));expand.setContentDescription("Routing preferences for "+selected.getText()+(open?", expanded":", collapsed"));});
            selected.setOnCheckedChangeListener((v,checked)->autoSave());
            apps.add(new AppRow(pkg,selected,category,role,suggested));
        }
        filter.addTextChangedListener(new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence x,int st,int c,int after){}
            public void onTextChanged(CharSequence x,int st,int before,int c){String q=x.toString().trim().toLowerCase(Locale.ROOT);for(Map.Entry<View,String> e:searchRows.entrySet())e.getKey().setVisibility(e.getValue().contains(q)?View.VISIBLE:View.GONE);}
            public void afterTextChanged(android.text.Editable x){}
        });
        button(root,"Check configuration (offline)",()->{try{makeIntent();notice.setText("Offline configuration passed. Network/TLS/peer tests run at Start.");}catch(Exception e){notice.setText("Configuration refused: "+preflightReason(e));}showPage(0);});
        button(root,"Save & return home",()->{try{confirmHomeSelection();save();notice.setText("Saved. Stop and Start to apply changes.");showPage(0);}catch(Exception e){notice.setText("Home route not saved: "+preflightReason(e));showPage(0);}});
        root=pages[4];
        label(root,"Activity",23);
        label(root,"Your connection activity at a glance.",13);
        LinearLayout activityRoot=root;
        status=label(panel(root,CARD),"Not connected",14);
        root=fold(activityRoot,"Developer diagnostics");
        button(root,"View detailed counters",()->{
            android.content.SharedPreferences p=getSharedPreferences(NativeAppRoutingService.PREFS,MODE_PRIVATE);
            String raw=p.getString("status","Not started");
            long age=android.os.SystemClock.elapsedRealtime()-p.getLong("heartbeat",0);
            if(!NativeAppRoutingService.running()||age<0||age>8000)raw="Last recorded diagnostics — NOT current protection evidence\n"+raw;
            new android.app.AlertDialog.Builder(this).setTitle("Detailed connection counters").setMessage(formatActivity(raw)).setPositiveButton("Close",null).show();
        });
        root=activityRoot;
        button(root,"Export health report (redacted)",()->startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("text/plain").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"wonhee-health.txt"),EXPORT_DIAGNOSTICS));
        button(root,"Copy redacted diagnostics",()->{
            android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            if(clipboard!=null)clipboard.setPrimaryClip(ClipData.newPlainText("Wonhee diagnostics",healthReport()));
        });
        root=fold(activityRoot,"Advanced connection diagnostics");
        button(root,"Test one route held (90 seconds)",()->new android.app.AlertDialog.Builder(this).setTitle("Route isolation simulation").setItems(new String[]{"Exit A","Exit B","Home"},(d,role)->new android.app.AlertDialog.Builder(this).setMessage("Temporarily drop traffic assigned to this route without changing its peer or rerouting packets. In Global DNS mode the configured DNS exit cannot be held. In split modes DNS traffic assigned to the held exit is blocked too. Other routes should continue. The timer is 90 seconds, including recovery time; a recovery does not cancel the hold.").setPositiveButton("Test",(x,b)->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.ISOLATION_TEST).putExtra("role",role))).setNegativeButton("Cancel",null).show()).setNegativeButton("Cancel",null).show());
        button(root,"End route isolation test",()->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.ISOLATION_TEST).putExtra("role",-1)));
        button(root,"Test independent peer restart",()->new android.app.AlertDialog.Builder(this).setTitle("Restart one peer").setItems(new String[]{"Exit A","Exit B","Home"},(d,role)->new android.app.AlertDialog.Builder(this).setMessage("Restart only the selected native peer. Its traffic is held until a fresh handshake. Enable automatic recovery first. Global DNS may be unavailable if its assigned exit is restarted.").setPositiveButton("Test",(x,b)->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.ROLE_RECOVERY_TEST).putExtra("role",role))).setNegativeButton("Cancel",null).show()).setNegativeButton("Cancel",null).show());
        button(root,"Test automatic recovery",()->new android.app.AlertDialog.Builder(this).setTitle("Test tunnel recovery?").setMessage("Restarts peer sessions while keeping the existing VPN. Selected apps may temporarily lose connectivity. Enable automatic recovery and restart first.").setPositiveButton("Test",(d,b)->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.RECOVERY_TEST))).setNegativeButton("Cancel",null).show());
        button(root,"Simulate tunnel failure (test guard)",()->new android.app.AlertDialog.Builder(this).setTitle("Test failure guard?").setMessage("This deliberately interrupts captured traffic until you press Stop.").setPositiveButton("Test",(d,b)->startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.GUARD_TEST))).setNegativeButton("Cancel",null).show());
        root=activityRoot;
        button(root,"Return home",()->showPage(0));
        // Historical lab screens are retired from the everyday VPN navigation.
        styleInputs(shell);setContentView(shell);wireDraftAutosave();showPage(0);refresh();
    }
    private LinearLayout panel(LinearLayout parent,int color){
        LinearLayout child=new LinearLayout(this);child.setOrientation(LinearLayout.VERTICAL);
        child.setPadding(dp(14),dp(10),dp(14),dp(10));child.setBackground(round(color,18));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(0,dp(5),0,dp(5));parent.addView(child,lp);return child;
    }
    private LinearLayout fold(LinearLayout parent,String title){
        LinearLayout card=panel(parent,CARD);LinearLayout child=new LinearLayout(this);child.setOrientation(LinearLayout.VERTICAL);
        Button toggle=button(card,title+"  +",()->{});toggle.setMinHeight(dp(48));
        card.addView(child);child.setVisibility(View.GONE);
        toggle.setOnClickListener(v->{boolean open=child.getVisibility()!=View.VISIBLE;child.setVisibility(open?View.VISIBLE:View.GONE);toggle.setText(title+(open?"  −":"  +"));toggle.setContentDescription(title+(open?", expanded":", collapsed"));});
        toggle.setContentDescription(title+", collapsed");return child;
    }
    private void bulkAssign(String filter){
        String query=filter.trim().toLowerCase(Locale.ROOT);List<AppRow> matching=new ArrayList<>();
        for(AppRow row:apps)if((row.selected.getText().toString()+" "+row.pkg).toLowerCase(Locale.ROOT).contains(query))matching.add(row);
        if(matching.isEmpty()){new android.app.AlertDialog.Builder(this).setMessage("No matching apps.").setPositiveButton("OK",null).show();return;}
        new android.app.AlertDialog.Builder(this).setTitle("Assign "+matching.size()+" matching apps")
            .setItems(new String[]{"Change category","Change individual exit"},(d,type)->{
                String[] options=type==0?AppUseCategories.LABELS:CHOICES;
                new android.app.AlertDialog.Builder(this).setTitle("Choose "+(type==0?"category":"exit")).setItems(options,(x,choice)->
                    new android.app.AlertDialog.Builder(this).setTitle("Apply to "+matching.size()+" apps?")
                        .setMessage(options[choice]+". Only matching app preferences change. Capture selection and other rules stay unchanged. Applies at next Start; resave persistent startup explicitly if needed.")
                        .setPositiveButton("Apply",(y,z)->{draftReady=false;try{for(AppRow row:matching){if(type==0)row.category.setSelection(choice);else row.role.setSelection(choice);}save();}finally{draftReady=true;}})
                        .setNegativeButton("Cancel",null).show()).setNegativeButton("Cancel",null).show();
            }).setNegativeButton("Cancel",null).show();
    }
    private void styleInputs(View view){
        if(view instanceof EditText){EditText e=(EditText)view;e.setTextColor(INK);e.setHintTextColor(MUTED);e.setBackgroundTintList(android.content.res.ColorStateList.valueOf(ACCENT));}
        else if(view instanceof CheckBox){CheckBox c=(CheckBox)view;c.setTextColor(INK);c.setButtonTintList(android.content.res.ColorStateList.valueOf(ACCENT));}
        if(view instanceof android.view.ViewGroup){android.view.ViewGroup g=(android.view.ViewGroup)view;for(int i=0;i<g.getChildCount();i++)styleInputs(g.getChildAt(i));}
    }
    // Small vector-like navigation marks; no animation or external artwork.
    private android.graphics.drawable.Drawable navIcon(int index,int color){
        int size=dp(20);android.graphics.Bitmap bitmap=android.graphics.Bitmap.createBitmap(size,size,android.graphics.Bitmap.Config.ARGB_8888);
        android.graphics.Canvas canvas=new android.graphics.Canvas(bitmap);canvas.scale(size/24f,size/24f);
        android.graphics.Paint paint=new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);paint.setColor(color);paint.setStyle(android.graphics.Paint.Style.STROKE);paint.setStrokeWidth(1.8f);paint.setStrokeJoin(android.graphics.Paint.Join.ROUND);paint.setStrokeCap(android.graphics.Paint.Cap.ROUND);
        android.graphics.Path path=new android.graphics.Path();
        switch(index){
            case 0:path.moveTo(3,11);path.lineTo(12,3);path.lineTo(21,11);path.moveTo(6,9);path.lineTo(6,21);path.lineTo(18,21);path.lineTo(18,9);break;
            case 1:canvas.drawCircle(12,5,2.5f,paint);canvas.drawCircle(5,18,2.5f,paint);canvas.drawCircle(19,18,2.5f,paint);path.moveTo(10.5f,7.5f);path.lineTo(6.5f,15.5f);path.moveTo(13.5f,7.5f);path.lineTo(17.5f,15.5f);break;
            case 2:path.moveTo(4,20);path.lineTo(4,12);path.lineTo(20,12);path.moveTo(16,8);path.lineTo(20,12);path.lineTo(16,16);path.moveTo(4,12);path.lineTo(4,4);path.lineTo(12,4);path.moveTo(8,1);path.lineTo(12,4);path.lineTo(8,7);break;
            case 3:path.moveTo(12,3);path.lineTo(20,6);path.lineTo(19,14);path.quadTo(18,19,12,22);path.quadTo(6,19,5,14);path.lineTo(4,6);path.close();break;
            default:path.moveTo(2,12);path.lineTo(7,12);path.lineTo(10,5);path.lineTo(14,19);path.lineTo(17,12);path.lineTo(22,12);break;
        }
        canvas.drawPath(path,paint);return new android.graphics.drawable.BitmapDrawable(getResources(),bitmap);
    }
    private int dp(int n){return (int)(n*getResources().getDisplayMetrics().density+0.5f);}
    private android.graphics.drawable.GradientDrawable round(int color,int radius){android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
    private TextView label(LinearLayout root,String value,int size){TextView v=new TextView(this);v.setText(value);v.setTextColor(INK);v.setTextSize(size);v.setLineSpacing(dp(2),1f);if(size>=18)v.setTypeface(android.graphics.Typeface.create("sans-serif-medium",android.graphics.Typeface.NORMAL));else if(size<=13)v.setTextColor(MUTED);v.setPadding(0,dp(6),0,dp(6));root.addView(v);return v;}
    private void styleButton(Button b,int fill,int foreground){
        int[][] states={new int[]{-android.R.attr.state_enabled},new int[]{}};
        android.graphics.drawable.StateListDrawable shape=new android.graphics.drawable.StateListDrawable();
        shape.addState(states[0],round(SURFACE,12));shape.addState(states[1],round(fill,12));
        b.setBackgroundTintList(null);
        b.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(0x2268449b),shape,round(0xffffffff,12)));
        b.setTextColor(new android.content.res.ColorStateList(states,new int[]{MUTED,foreground}));
    }
    private Button button(LinearLayout root,String value,Runnable action){Button b=new Button(this);b.setAllCaps(false);b.setText(value);b.setTextColor(INK);styleButton(b,SURFACE,INK);b.setMinHeight(dp(48));b.setPadding(dp(12),dp(8),dp(12),dp(8));b.setOnClickListener(v->action.run());LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(0,dp(3),0,dp(3));root.addView(b,lp);return b;}
    private void showPage(int next){page=next;for(int i=0;i<pages.length;i++){pages[i].setVisibility(i==next?View.VISIBLE:View.GONE);tabs[i].setBackgroundTintList(android.content.res.ColorStateList.valueOf(i==next?ACCENT:SURFACE));tabs[i].setTextColor(i==next?PRIMARY_TEXT:INK);tabs[i].setCompoundDrawablesWithIntrinsicBounds(null,navIcon(i,i==next?PRIMARY_TEXT:INK),null,null);}scroll.scrollTo(0,0);updateLive();}
    @Override protected void onResume(){
        super.onResume();ui.removeCallbacks(tick);ui.post(tick);NativeAppRoutingService.recheckRememberedLan();
        if(returningFromVpnSettings){
            returningFromVpnSettings=false;
            // Only the foreground user-authorized workflow may continue here.
            // Never resume a kernel cleanup automatically after process death.
            continueDisconnect(false);
        }
    }
    @Override protected void onPause(){ui.removeCallbacks(tick);autoSave();super.onPause();}
    @Override public void onBackPressed(){if(page!=0)showPage(0);else super.onBackPressed();}
    private void updateLive(){
        if(headline==null||status==null)return;
        android.content.SharedPreferences prefs=getSharedPreferences(NativeAppRoutingService.PREFS,MODE_PRIVATE);
        String state=prefs.getString("state","IDLE"),report=prefs.getString("status","Not started");
        long age=android.os.SystemClock.elapsedRealtime()-prefs.getLong("heartbeat",0);
        if(!NativeAppRoutingService.running()&&NativeGuardLifecycle.liveState(state))state="INACTIVE";
        if(NativeGuardLifecycle.liveState(state)&&(age<0||age>8000)&&NativeAppRoutingService.running())state="STALE";
        if(state.equals("INACTIVE")||state.equals("STALE"))report="Last recorded diagnostics — NOT current protection evidence\n"+report;
        boolean busy=NativeAppRoutingService.running();
        if(approvedLan!=null&&busy&&prefs.getString("localLanStatus","").startsWith("Suspended")&&!disconnectInProgress)clearLanApproval();
        if(localLanButton!=null){localLanButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress);localLanButton.setText(approvedLan==null?"Select / approve saved LAN":"Review / remove LAN approval");}
        if(forgetTrustedLanButton!=null){forgetTrustedLanButton.setVisibility(NativeTrustedLan.saved(this)?View.VISIBLE:View.GONE);forgetTrustedLanButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress);}
        if(localLanReceipt!=null)localLanReceipt.setText(busy?"Local LAN · "+prefs.getString("localLanSummary","Not active"):approvedLan==null?(NativeTrustedLan.saved(this)?"Remembered Wi-Fi · restored when recognized during manual VPN":"Off · "+savedLanRanges().size()+" saved LAN range(s) · select and approve"):"Next Connect · approved "+approvedLanRanges+(trustedLan?" · remembered Wi-Fi":rememberLan?" · current live link":" · once"));
        int heldRole=prefs.getInt("isolationRole",-1);
        long holdSeconds=Math.max(0,(prefs.getLong("isolationUntil",0)-android.os.SystemClock.elapsedRealtime()+999)/1000);
        headline.setText(state.equals("ACTIVE")?(prefs.getBoolean("homeUnavailable",false)?"Partially connected · Home blocked":heldRole>=0&&heldRole<3&&holdSeconds>0?"Connected · "+NativePeerProfiles.SLOTS[heldRole]+" held · "+holdSeconds+" s":"Connected"):state.equals("BLOCKED")?"Traffic blocked":state.equals("RECOVERING")?"Recovering · traffic held":state.equals("CAPTURE_LOST")?"Capture lost · protection unconfirmed":state.equals("STARTING")?"Connecting…":state.equals("STOPPING")?"Disconnecting · cleaning up":state.equals("STALE")?"Status stale":state.equals("FAILED")?"Connection refused":state.equals("INACTIVE")?"Service ended · protection unconfirmed":"Disconnected");
        if(!busy&&NativeEgressGuard.pending(this))headline.setText(disconnectInProgress?"Finishing disconnect…":NativeEgressGuard.rebootCheckAvailable(this)?"Reboot detected · protection unconfirmed":"VPN stopped · firewall cleanup needed");
        else if(disconnectInProgress)headline.setText("Disconnecting…");
        if(peerDetailsStatus!=null)peerDetailsStatus.setText(state.equals("ACTIVE")?prefs.getString("peerDetails","Awaiting peer evidence")+"\n"+prefs.getString("trialStatus","No recovery trial"):state.equals("FAILED")&&report.contains("PEER_HANDSHAKE_TIMEOUT")?report:"Not active");
        if(underlayStatus!=null)underlayStatus.setText(busy?"Physical connection · "+prefs.getString("underlay","pending"):"Physical connection · disconnected");
        speed.setText("↓ "+NativeRoutingMetrics.rate(state.equals("ACTIVE")?prefs.getLong("downRate",0):0)+"    ↑ "+NativeRoutingMetrics.rate(state.equals("ACTIVE")?prefs.getLong("upRate",0):0));
        blocked.setText("Blocked DNS · "+prefs.getLong("blocked",0));
        boolean active=state.equals("ACTIVE");
        if(notice!=null&&"Starting…".contentEquals(notice.getText())){
            if(active)notice.setText("");
            else if(state.equals("FAILED")||state.equals("BLOCKED")||state.equals("CAPTURE_LOST")||state.equals("INACTIVE")||state.equals("STALE")||state.equals("STOPPED"))notice.setText(headline.getText());
        }
        if(connectionMode!=null)connectionMode.setText(active?"CURRENT CONNECTION":(rootGuardSelected()?"ENHANCED":"STANDARD")+" · NEXT CONNECTION");
        if(tunnelOverview!=null){
            int ready=active?prefs.getInt("readyPeerMask",0):0;
            int total=active?prefs.getInt("activePeerCount",0):0;
            tunnelOverview.setText(active?Integer.bitCount(ready)+" / "+total+" tunnels verified":"Tunnel status · not connected");
            for(int i=0;i<tunnelBadges.length;i++){
                TextView badge=tunnelBadges[i];if(badge==null)continue;
                badge.setVisibility(active&&i<total?View.VISIBLE:View.GONE);
                String peerState=heldRole==i&&holdSeconds>0?"Held":(ready&(1<<i))!=0?"Authenticated":"Not verified";
                badge.setText(NativePeerProfiles.SLOTS[i]+"\n"+peerState);
            }
        }
        boolean freshGuard=active&&prefs.getString("egressGuardStatus","").startsWith("Verified");
        if(homeHealth!=null)homeHealth.setText("Session · "+(active?(prefs.getBoolean("standardLockdownProof",false)?"Standard · Android lockdown active":prefs.getBoolean("androidLockdown",false)&&freshGuard?"Enhanced · persistent protection reported active":freshGuard?"Enhanced · root guard verified":"Connected · see Protection for guard status"):"No fresh active connection")
            +"\nPhysical network · "+(active?prefs.getString("underlay","Unknown"):"Not active")
            +"\nAndroid VPN validation · "+(active?prefs.getString("vpnAndroidValidation","Unknown"):"Not active")
            +(active&&prefs.getBoolean("wifiValidationMismatch",false)?"\nAndroid Wi-Fi check failed while VPN is validated. This does not prove leak protection or full app reachability. See Protection.":"")
            +"\nLocal LAN · "+(active?prefs.getString("localLanSummary","Not reported"):"Not active")
            +"\nEncrypted DNS · "+(active?prefs.getString("dnsActiveConfig","Not reported"):"Not active")
            +"\nRoot firewall · "+(freshGuard?"Verified in latest service report":active?"Not verified":"No current proof")
            +"\nPeer evidence · "+(active?prefs.getString("peerEvidence","Not reported"):"Not active")
            +(active?"\n"+prefs.getString("networkPreference","")+" · migrations "+prefs.getLong("networkMigrations",0)+" · validation losses "+prefs.getLong("validationLosses",0)+"\nLast recovery: "+prefs.getString("lastRecoveryReason","none")+" · "+prefs.getLong("lastRecoveryMs",0)+" ms":"")
            +"\nSaved startup · "+(NativeLockdownSnapshot.present(this)?"Present":"None"));
        if(webTestStatus!=null){webTestStatus.setVisibility(active&&rootExperiments()?View.VISIBLE:View.GONE);webTestStatus.setText("Protected internet · "+(active?prefs.getString("protectedWebTest","Not tested"):"Not active"));}
        if(webTestButton!=null){webTestButton.setVisibility(active&&rootExperiments()?View.VISIBLE:View.GONE);webTestButton.setEnabled(freshGuard);}
        if(homeRetry!=null){homeRetry.setText("Retry Android lockdown connection");homeRetry.setVisibility(!busy&&NativeLockdownSnapshot.present(this)&&!NativeEgressGuard.pending(this)?View.VISIBLE:View.GONE);homeRetry.setEnabled(!rootRecoveryBusy&&!disconnectInProgress);}
        if(prepareUpdateHome!=null)prepareUpdateHome.setEnabled(!rootRecoveryBusy);
        if(prepareUpdateProtection!=null)prepareUpdateProtection.setEnabled(!rootRecoveryBusy);
        if(everydayButton!=null)everydayButton.setEnabled(canStageStandard());
        if(maintenanceStatus!=null)maintenanceStatus.setText(busy?"Connection running · not ready for update":maintenanceReceipt);
        if(dnsPending!=null){
            int provider=dnsProvider.getSelectedItemPosition(),mode=dnsMode.getSelectedItemPosition(),role=dnsRole.getSelectedItemPosition(),alternate=dnsAlternate.getSelectedItemPosition();
            if(NativeDnsTransportPolicy.supports(provider,mode)&&role>=0&&role<2&&alternate>=0&&alternate<2){
                String endpoint=(alternate==0?NativeProtectedDnsRelay.IPS:NativeProtectedDnsRelay.SECONDARY_IPS)[provider];
                int strategy=dnsStrategy.getSelectedItemPosition();
                String route=strategy==0?"Global "+NativePeerProfiles.SLOTS[role]:strategy==2?"Strict · unattributed blocked":"Follow · shared resolver "+NativePeerProfiles.SLOTS[role];
                String configured=NativeProtectedDnsRelay.NAMES[provider]+" · "+NativeDnsTransportPolicy.LABELS[mode]+" · "+route+" · "+endpoint;
                boolean pending=active&&(strategy!=prefs.getInt("dnsActiveStrategy",-1)||provider!=prefs.getInt("dnsActiveProvider",-1)||mode!=prefs.getInt("dnsActiveMode",-1)||role!=prefs.getInt("dnsActiveRole",-1)||alternate!=prefs.getInt("dnsActiveAlternate",-1));
                dnsPending.setText("Configured for next Start\n"+configured+(pending?"\nRestart required · active DNS unchanged":""));
            }else dnsPending.setText("Configured DNS · unsupported selection; Start will be refused");
        }
        if(dnsHealth!=null)dnsHealth.setText("Active DNS · "+(active?prefs.getString("dnsActiveConfig","")+"\nHealth: "+prefs.getString("dnsHealth","Waiting")+"\nTest: "+prefs.getString("dnsProbe","Not tested"):"Not active"));
        if(dnsTestButton!=null)dnsTestButton.setEnabled(busy&&state.equals("ACTIVE"));
        if(functionalTestButton!=null)functionalTestButton.setEnabled(busy&&active);
        if(functionalStatus!=null)functionalStatus.setText("Functional DNS test · "+(active?prefs.getString("dnsFunctional","Not tested"):"Not active"));
        int selected=0;for(AppRow r:apps)if(r.selected.isChecked())selected++;
        String problem=setupProblem();
        if(setupStatus!=null)setupStatus.setText("Next connection · "+topologyName()+"\n"+(problem.isEmpty()?"Profiles and topology ready · Connect runs final checks.":preflightReason(new NativePeerProfiles.Rejected(problem))));
        for(int i=0;i<3;i++)if(profileReceipts[i]!=null){
            boolean enabled=i==0||i==1&&!singleExit.isChecked()||i==2&&home.isChecked()&&!singleExit.isChecked();
            String receipt=!profileInventoryReady?"Profile status unavailable":!profilePresent[i]?(enabled?"Required · import profile":"Optional · not imported"):!enabled?"Saved · not enabled for next connection":i==2&&problem.equals("HOME_CONFIRMATION_REQUIRED")?"Saved · confirm Home networks":"Saved · enabled for next connection";
            if(busy&&state.equals("ACTIVE")){
                int activeCount=prefs.getInt("activePeerCount",0),readyMask=prefs.getInt("readyPeerMask",0);
                boolean held=heldRole==i&&holdSeconds>0;
                receipt+="\nCurrent session · "+(i>=activeCount?"Not enabled":held?"Held / blocked":(readyMask&(1<<i))!=0?"Peer authenticated":"Peer unavailable / blocked");
            }
            if(profilePresent[i]&&profileLabels[i]!=null&&!profileLabels[i].isEmpty())receipt=profileLabels[i]+"\n"+receipt;
            profileReceipts[i].setText(receipt);
            if(profileRename[i]!=null){profileRename[i].setEnabled(profileInventoryReady&&profilePresent[i]&&!busy&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress);profileRename[i].setText(profileLabels[i]==null||profileLabels[i].isEmpty()?"Name saved profile":"Rename saved profile");}
        }
        if(!busy)startButton.setText(problem.isEmpty()?"Connect":"Continue setup");
        if(topologyButton!=null){topologyButton.setText("Connection type · "+topologyName());topologyButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy);}
        if(setupButton!=null){setupButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy);setupButton.setVisibility(View.GONE);}
        if(connectionHelp!=null){
            boolean failed=state.equals("FAILED")||state.equals("BLOCKED")||state.equals("CAPTURE_LOST");
            connectionHelp.setVisibility(failed?View.VISIBLE:View.GONE);
            if(failed){
                String firstLine=report.split("\\n",2)[0];
                connectionHelp.setText(failureGuidance(report)+"\n\nReason: "+firstLine+"\nOpen Activity for the complete local report.");
            }
        }
        if(summary!=null)summary.setText("Next connection · "+(allApps.isChecked()?"All-app capture":selected+" apps selected")+" · "+(singleExit.isChecked()?"1 exit · Exit A":home.isChecked()?"2 exits + Home":"2 exits")+"\nProtection: "+PROTECTION_MODES[Math.max(0,Math.min(PROTECT_STRICT,protection()))]+"\nChanges apply on next Start.");
        if(validationStatus!=null)validationStatus.setText("Validation bridge · "+(busy?prefs.getString("validationStatus","Pending"):"Off"));
        if(rootGuardStatus!=null)rootGuardStatus.setText("Root guard · "+(state.equals("STALE")?"Service heartbeat stale · protection unconfirmed":busy?prefs.getString("egressGuardStatus","Waiting for VPN") : NativeEgressGuard.staleStatus(this)));
        if(rootInspectButton!=null)rootInspectButton.setEnabled(!busy&&!rootRecoveryBusy);
        if(rootRecoverButton!=null)rootRecoverButton.setEnabled(!busy&&!rootRecoveryBusy&&NativeEgressGuard.pending(this));
        if(rootRebootButton!=null)rootRebootButton.setEnabled(!busy&&!rootRecoveryBusy&&NativeEgressGuard.rebootCheckAvailable(this));
        String guidedMessage=busy?(state.equals("ACTIVE")&&prefs.getBoolean("androidLockdown",false)?"Android lockdown configured · "+(prefs.getBoolean("standardLockdownProof",false)?"Standard capture verified":freshGuard?"Enhanced root guard verified":"protection unconfirmed"):state.equals("BLOCKED")?(report.contains("EGRESS_RETAINED_FILTER_OBJECTS")?"Blocked · unjournaled firewall rules. Disable lockdown, Stop, inspect offline. Do not reset app data.":"Blocked · see Activity for exact reason"):"Connection "+state+" · stop before changing setup"):
            NativeEgressGuard.pending(this)?"Guard journal pending · inspect/recover offline":
            NativeLockdownSnapshot.present(this)?"Saved configuration ready · enable Android Always-on and Block connections without VPN, then Retry if needed":"Not configured · use Set up persistent protection";
        if(guidedStatus!=null)guidedStatus.setText(guidedMessage);
        if(guidedStatusHome!=null)guidedStatusHome.setText(guidedMessage);
        if(guidedProtectionHome!=null)guidedProtectionHome.setEnabled(!busy&&!rootRecoveryBusy&&!disconnectInProgress);
        if(guidedProtectionButton!=null)guidedProtectionButton.setEnabled(!busy&&!rootRecoveryBusy&&!disconnectInProgress);
        if(lockdownStatus!=null)lockdownStatus.setText("Saved startup configuration · "+(NativeLockdownSnapshot.present(this)?"present (revalidated on start)":"none")+(busy&&prefs.getBoolean("androidLockdown",false)?" · Android lockdown configured":" · check Android VPN settings"));
        if(bootAuditStatus!=null)bootAuditStatus.setText(NativeBootAudit.summary(this));
        if(recoveryMonitorStatus!=null)recoveryMonitorStatus.setText(NativeRecoveryMonitor.summary(this));
        if(lockdownSave!=null)lockdownSave.setEnabled(!busy&&!rootRecoveryBusy&&!NativeEgressGuard.pending(this));
        if(lockdownForget!=null)lockdownForget.setEnabled(!busy&&!rootRecoveryBusy&&NativeLockdownSnapshot.present(this));
        startButton.setEnabled(!busy&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress&&!NativeEgressGuard.pending(this));
        stopButton.setEnabled(busy&&!state.equals("STOPPING")&&!rootRecoveryBusy&&!disconnectInProgress);
        stopButton.setText(state.equals("STOPPING")?"Disconnecting…":"Disconnect");
        boolean needsCleanup=!busy&&NativeEgressGuard.pending(this);
        if(finishDisconnectButton!=null){
            finishDisconnectButton.setVisibility(needsCleanup?View.VISIBLE:View.GONE);
            finishDisconnectButton.setEnabled(needsCleanup&&!rootRecoveryBusy&&!archiveBusy&&!disconnectInProgress);
        }
        startButton.setVisibility(busy||needsCleanup?View.GONE:View.VISIBLE);stopButton.setVisibility(busy?View.VISIBLE:View.GONE);status.setText(active?headline.getText().toString()+"\n"+Integer.bitCount(prefs.getInt("readyPeerMask",0))+" / "+prefs.getInt("activePeerCount",0)+" tunnels verified\n↓ "+NativeRoutingMetrics.rate(prefs.getLong("downRate",0))+"    ↑ "+NativeRoutingMetrics.rate(prefs.getLong("upRate",0))+"\nBlocked DNS · "+prefs.getLong("blocked",0)+"\nLocal LAN · "+prefs.getString("localLanSummary","Not reported"):headline.getText().toString());
    }
    private static String formatActivity(String report){
        return report.replace("\nDNS provider=","\n\nDNS relay\nDNS provider=")
            .replace(" TLS opened=","\n\nTLS pool\nTLS opened=")
            .replace(" QUIC opened=","\n\nQUIC connections\nQUIC opened=")
            .replace(" DNS coalesced=","\n\nDNS latency\nDNS coalesced=")
            .replace(" QUIC fresh retries=","\n\nQUIC failures and retries\nQUIC fresh retries=")
            .replace(" QUIC socket tx=","\n\nQUIC packet evidence\nQUIC socket tx=")
            .replace(" DNS probe attempts=","\n\nDNS probe\nDNS probe attempts=")
            .replace("\nunderlay=","\n\nPhysical network\nunderlay=")
            .replace("\nDNS firewall drops=","\n\nProtection counters\nDNS firewall drops=")
            .replace("\nactive tuples=","\n\nFlow accounting\nactive tuples=");
    }
    private String restoreHomeSelection(){
        String current=draft.getString("homeCidr","");
        try{
            SecureTunnelProfileStore.Profile profile=NativePeerProfiles.load(this)[2];
            if(profile==null)return current;
            if(draft.getBoolean(HOME_RECONFIRM,false))return current;
            String selected=NativeHomeRoutes.restoreSelection(profile.configuration,draft.getString(CONFIRMED_HOME,""),current);
            android.content.SharedPreferences.Editor e=draft.edit().putString("homeCidr",selected);
            if(!selected.isEmpty())e.putString(CONFIRMED_HOME,selected);
            else e.remove(CONFIRMED_HOME);
            if(!e.commit())throw new java.io.IOException("Home route save failed");
            return selected;
        }catch(Exception e){return current;}
    }
    private void confirmHomeSelection()throws Exception{
        if(!home.isChecked())return;
        if(draft.getBoolean(HOME_RECONFIRM,false))throw new NativePeerProfiles.Rejected("HOME_CONFIRMATION_REQUIRED");
        String selected=NativeHomeRoutes.normalize(homeCidr.getText().toString().trim());
        NativePeerProfiles.requireSavedHomeRoute(this,selected);
        if(!draft.edit().putString(CONFIRMED_HOME,selected).putString("homeCidr",selected).commit())
            throw new java.io.IOException("Home route save failed");
    }
    private void pickHomeRoute(){
        try{
            SecureTunnelProfileStore.Profile profile=NativePeerProfiles.load(this)[2];
            if(profile==null){notice.setText("Import Home first.");showPage(0);return;}
            List<String> routes=NativeHomeRoutes.fromConfig(profile.configuration);
            List<String> dnsHosts=NativeHomeRoutes.dnsHostSuggestions(profile.configuration);
            LinearLayout form=new LinearLayout(this);form.setOrientation(LinearLayout.VERTICAL);form.setPadding(dp(20),dp(8),dp(20),dp(8));
            label(form,NativeHomeRoutes.broadInternet(profile.configuration)?"Profile saved. Broad AllowedIPs (including Internet defaults) are valid. Choose only the private destinations you want Home to reach; Internet traffic stays on its selected exit.":"Confirm the networks you want to reach through Home. Only destinations authorized by your imported profile are permitted.",14);
            label(form,"Enter a private server address (example: 192.168.1.10) or a network (example: 192.168.1.0/24), separated by commas. A bare address means one host (/32). The VPN interface address alone does not identify your LAN.",13);
            EditText input=new EditText(this);input.setSingleLine(false);input.setSaveEnabled(false);input.setHint("Home networks");
            input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(NativeAppRoutingPolicy.MAX_HOME_SCOPE_LENGTH)});
            input.setText(homeCidr.getText().toString());form.addView(input);
            for(String route:routes)button(form,"Add suggested network: "+route,()->{
                String current=input.getText().toString().trim();input.setText(current.isEmpty()?route:current+","+route);
            });
            List<CheckBox> dnsChoices=new ArrayList<>();
            List<String> offered=dnsHosts.subList(0,Math.min(4,dnsHosts.size()));
            if(!offered.isEmpty())label(form,"Optional direct Home DNS · off by default. Only explicitly addressed queries to checked private servers inside confirmed networks go through Home. These queries use WireGuard encryption, not Wonhee's DNS filtering or encrypted DNS relay. Ordinary Android DNS stays with Wonhee. No fallback.",13);
            Set<String> previously=new HashSet<>(Arrays.asList(draft.getString(HOME_DNS,"").split(",")));
            for(String host:offered){
                CheckBox choice=new CheckBox(this);choice.setText("Allow direct DNS to "+host.substring(0,host.length()-3));
                choice.setChecked(!draft.getBoolean(HOME_RECONFIRM,false)&&previously.contains(host));form.addView(choice);dnsChoices.add(choice);
            }
            label(form,"Confirming networks does not enable Home. Choose A + B + Home as your connection type when ready. IPv6 forwarding is not supported in this preview.",13);
            android.app.AlertDialog dialog=new android.app.AlertDialog.Builder(this).setTitle("Configure your home network").setView(form)
                .setPositiveButton("Confirm networks",null).setNegativeButton("Cancel",null).create();
            dialog.setOnShowListener(d->dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                try{
                    String selected=NativeHomeRoutes.normalizeUserInput(input.getText().toString().trim());
                    NativePeerProfiles.requireSavedHomeRoute(this,selected);
                    List<String> selectedDns=new ArrayList<>();
                    for(int i=0;i<offered.size();i++)if(dnsChoices.get(i).isChecked())selectedDns.add(offered.get(i));
                    String dnsSelection=String.join(",",selectedDns);
                    NativePeerProfiles.requireSavedHomeDns(this,selected,dnsSelection);
                    if(!draft.edit().putString(CONFIRMED_HOME,selected).putString("homeCidr",selected).putBoolean(HOME_RECONFIRM,false).putString(HOME_DNS,dnsSelection).commit())throw new java.io.IOException();
                    homeCidr.setText(selected);save();dialog.dismiss();updateLive();
                }catch(Exception e){input.setError("Profile remains saved. Enter distinct private IPv4 hosts or networks covered by AllowedIPs. Do not enter Internet defaults here. Checked DNS hosts must be inside the selected destinations.");}
            }));
            dialog.show();
        }catch(Exception e){new android.app.AlertDialog.Builder(this).setMessage("Home profile could not be read.").setPositiveButton("OK",null).show();}
    }
    private Spinner spinner(LinearLayout root,String[] options,int index){
        Spinner s=new Spinner(this);s.setMinimumHeight(dp(48));ArrayAdapter<String> a=new ArrayAdapter<String>(this,android.R.layout.simple_spinner_item,options){
            @Override public View getView(int p,View convert,android.view.ViewGroup parent){View v=super.getView(p,convert,parent);if(v instanceof TextView)((TextView)v).setTextColor(INK);return v;}
            @Override public View getDropDownView(int p,View convert,android.view.ViewGroup parent){View v=super.getDropDownView(p,convert,parent);v.setBackgroundColor(CARD);if(v instanceof TextView)((TextView)v).setTextColor(INK);return v;}
        };s.setPopupBackgroundDrawable(round(CARD,12));
        a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);s.setAdapter(a);s.setSelection(index>=0&&index<options.length?index:0);root.addView(s);return s;
    }
    private int value(Spinner spinner){return VALUES[spinner.getSelectedItemPosition()];}
    private void save(){
        android.content.SharedPreferences.Editor e=draft.edit().putBoolean("singleExit",singleExit.isChecked()).putBoolean("home",home.isChecked()).putString("homeCidr",homeCidr.getText().toString().trim()).putInt("default",fallback.getSelectedItemPosition());
        e.putInt("bootstrapOption",bootstrapOption.getSelectedItemPosition()).putBoolean("allApps",allApps.isChecked()).putBoolean("autoRecovery",autoRecovery.isChecked()).putInt("networkPreference",networkPreference.getSelectedItemPosition());
        e.putBoolean("rootEgressGuard",rootGuardSelected()).putBoolean("rootLocalDiscovery",discoverySelected()).putBoolean("validationCompat",bridgeSelected()).putBoolean("strictIpGuard",strictSelected());
        e.putInt("dnsStrategy",dnsStrategy.getSelectedItemPosition()).putInt("dnsMode",dnsMode.getSelectedItemPosition()).putInt("dnsProvider",dnsProvider.getSelectedItemPosition()).putInt("dnsRole",dnsRole.getSelectedItemPosition()).putInt("dnsAlternate",dnsAlternate.getSelectedItemPosition()).putBoolean("hostsEnabled",hostsEnabled.isChecked()).putBoolean("blockExternal853",blockExternal853.isChecked());
        for(int i=0;i<categories.length;i++)e.putInt("cat"+i,categories[i].getSelectedItemPosition());
        for(int i=0;i<protocols.length;i++)e.putInt("proto"+i,protocols[i].getSelectedItemPosition());
        for(AppRow r:apps)e.putBoolean("selected:"+r.pkg,r.selected.isChecked()).putInt("category:"+r.pkg,r.category.getSelectedItemPosition()).putInt("role:"+r.pkg,r.role.getSelectedItemPosition());
        for(int i=0;i<overrides.length;i++)e.putString("endpointOverride"+i,overrides[i].getText().toString().trim());
        e.apply();
    }
    private int protection(){return rootExperiments()?protectionMode.getSelectedItemPosition():PROTECT_OFF;}
    private boolean rootGuardSelected(){return protection()!=PROTECT_OFF;}
    private boolean strictSelected(){return protection()==PROTECT_STRICT;}
    private boolean bridgeSelected(){return protection()==PROTECT_WIFI;}
    private boolean discoveryAllowed(){return protection()==PROTECT_DNS||protection()==PROTECT_WIFI;}
    private boolean discoverySelected(){return discoveryAllowed()&&rootLocalDiscovery.isChecked();}
    private void autoSave(){if(draftReady)save();}
    private void wireDraftAutosave(){
        AdapterView.OnItemSelectedListener change=new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int pos,long id){autoSave();}
            public void onNothingSelected(AdapterView<?> p){}
        };
        for(Spinner v:new Spinner[]{fallback,dnsProvider,dnsRole,dnsMode,dnsAlternate,networkPreference,bootstrapOption,dnsStrategy})v.setOnItemSelectedListener(change);
        protectionMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int pos,long id){
                rootLocalDiscovery.setEnabled(discoveryAllowed());
                if(!discoveryAllowed())rootLocalDiscovery.setChecked(false);
                autoSave();
            }
            public void onNothingSelected(AdapterView<?> p){}
        });
        for(Spinner v:categories)v.setOnItemSelectedListener(change);
        for(Spinner v:protocols)v.setOnItemSelectedListener(change);
        for(AppRow r:apps){r.category.setOnItemSelectedListener(change);r.role.setOnItemSelectedListener(change);}
        for(CheckBox v:new CheckBox[]{singleExit,home,hostsEnabled,blockExternal853,autoRecovery,rootLocalDiscovery})v.setOnCheckedChangeListener((b,on)->autoSave());
        android.text.TextWatcher edits=new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence s,int st,int c,int a){}
            public void onTextChanged(CharSequence s,int st,int b,int c){autoSave();}
            public void afterTextChanged(android.text.Editable e){}
        };
        homeCidr.addTextChangedListener(edits);
        for(EditText v:overrides)v.addTextChangedListener(edits);
        draftReady=true;
    }
    private static boolean indexedKey(String key,String prefix,int limit){
        if(!key.startsWith(prefix))return false;
        try{int i=Integer.parseInt(key.substring(prefix.length()));return i>=0&&i<limit&&key.equals(prefix+i);}catch(NumberFormatException e){return false;}
    }
    private static boolean appKey(String key,String prefix){return key.startsWith(prefix)&&AppUseCategories.validPackageName(key.substring(prefix.length()));}
    private static boolean routingKey(String k){
        return k.equals("dnsStrategy")||k.equals("dnsRole")||k.equals("default")||k.equals("allApps")||k.equals("home")||k.equals("singleExit")||k.equals("homeCidr")
            ||indexedKey(k,"cat",AppUseCategories.LABELS.length)||indexedKey(k,"proto",NativeAppRoutingPolicy.SELECTORS.length)
            ||appKey(k,"selected:")||appKey(k,"category:")||appKey(k,"role:");
    }
    private static void putRoutingValue(android.content.SharedPreferences.Editor e,String k,Object v){
        if(!routingKey(k))throw new IllegalArgumentException("Unknown routing key");
        if(k.equals("allApps")||k.equals("home")||k.equals("singleExit")||appKey(k,"selected:")){
            if(!(v instanceof Boolean))throw new IllegalArgumentException("Invalid boolean");
            e.putBoolean(k,(Boolean)v);return;
        }
        if(k.equals("homeCidr")){
            if(!(v instanceof String)||((String)v).length()>NativeAppRoutingPolicy.MAX_HOME_SCOPE_LENGTH)throw new IllegalArgumentException("Invalid Home CIDR");
            if(!((String)v).isEmpty())NativeHomeRoutes.normalize((String)v);
            e.putString(k,(String)v);return;
        }
        int limit=k.equals("dnsStrategy")?3:(k.equals("default")||k.equals("dnsRole"))?2:appKey(k,"category:")?AppUseCategories.LABELS.length:CHOICES.length;
        if(!(v instanceof Integer)||(Integer)v<0||(Integer)v>=limit)throw new IllegalArgumentException("Invalid routing choice");
        e.putInt(k,(Integer)v);
    }
    private void exportRouting(android.net.Uri uri)throws Exception{
        org.json.JSONObject values=new org.json.JSONObject();
        for(Map.Entry<String,?> entry:draft.getAll().entrySet())if(routingKey(entry.getKey()))values.put(entry.getKey(),entry.getValue());
        byte[] bytes=new org.json.JSONObject().put("schema",1).put("routing",values).toString(2).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if(bytes.length>1048576)throw new java.io.IOException("Routing backup too large");
        try(java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new java.io.IOException("No output");out.write(bytes);}
    }
    private void importRouting(android.net.Uri uri)throws Exception{
        byte[] bytes;
        try(InputStream in=getContentResolver().openInputStream(uri);java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
            if(in==null)throw new java.io.IOException("No input");
            byte[] buf=new byte[8192];int n;
            while((n=in.read(buf))!=-1){if(out.size()+n>1048576)throw new java.io.IOException("Routing backup too large");out.write(buf,0,n);}
            bytes=out.toByteArray();
        }
        org.json.JSONObject root=new org.json.JSONObject(new String(bytes,java.nio.charset.StandardCharsets.UTF_8));
        if(root.length()!=2||!(root.get("schema") instanceof Integer)||root.getInt("schema")!=1)throw new IllegalArgumentException("Unsupported backup schema");
        org.json.JSONObject values=root.getJSONObject("routing");
        if(!values.has("default")||!values.has("allApps")||!values.has("home")||!values.has("homeCidr"))throw new IllegalArgumentException("Incomplete backup");
        if(values.getBoolean("home")&&values.getString("homeCidr").isEmpty())throw new IllegalArgumentException("Missing Home CIDR");
        android.content.SharedPreferences.Editor e=draft.edit();
        for(String key:draft.getAll().keySet())if(routingKey(key))e.remove(key);
        e.remove(HOME_DNS);
        for(Iterator<String> it=values.keys();it.hasNext();){String k=it.next();putRoutingValue(e,k,values.get(k));}
        // A covered explicit backup selection is legitimate. An invalid
        // legacy draft must not overwrite the confirmed route.
        try{
            SecureTunnelProfileStore.Profile profile=NativePeerProfiles.load(this)[2];
            String imported=values.getString("homeCidr");
            if(profile!=null&&NativeHomeRoutes.covers(profile.configuration,imported))e.putString(CONFIRMED_HOME,imported);
        }catch(Exception ignored){}
        if(!e.commit())throw new java.io.IOException("Could not save routing backup");
        draftReady=false;recreate();
    }
    private void requestHostsExport(){
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("text/plain").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"wonhee-blocklist.txt"),EXPORT_HOSTS);
    }
    private void exportHosts(android.net.Uri uri){
        new Thread(()->{
            String receipt;
            try(java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")){
                if(out==null)throw new java.io.IOException();
                RootBlocklistStore.Snapshot snapshot=RootBlocklistStore.exportTo(getFilesDir(),out);
                receipt="Tracker list exported · "+snapshot.summary();
            }catch(Exception e){receipt="Tracker export refused · no valid list or destination unavailable";}
            final String result=receipt;runOnUiThread(()->{if(!isDestroyed()){notice.setText(result);showPage(0);}});
        },"WonheeHostsExport").start();
    }
    private void requestProfileArchive(boolean exporting){
        if(archiveBusy)return;
        if(!exporting&&!settingsRestoreAllowed()){new android.app.AlertDialog.Builder(this).setMessage("Stop VPN, disable Android always-on and lockdown, and resolve any retained guard before restoring profiles.").setPositiveButton("OK",null).show();return;}
        new android.app.AlertDialog.Builder(this).setTitle(exporting?"Export encrypted profiles?":"Restore encrypted profiles?")
            .setMessage(exporting?"Creates a password-encrypted file containing your WireGuard private keys for Exit A and any saved Exit B or Home profiles. Use a strong unique passphrase (for example five or more random words). Keep the file and passphrase separately. Lost passphrases cannot be recovered. No plaintext credential file is created.":"Replaces Exit A, Exit B and optional Home with the authenticated archive contents. Any absent Exit B or Home slot is removed from this installation. Export the current profiles first if you need to retain them. Other saved profiles remain unchanged. Review routing and resave persistent startup after restore.")
            .setPositiveButton("Continue",(d,b)->startActivityForResult(new Intent(exporting?Intent.ACTION_CREATE_DOCUMENT:Intent.ACTION_OPEN_DOCUMENT).setType(exporting?"application/octet-stream":"*/*").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"wonhee-profiles.wnv"),exporting?EXPORT_PROFILES:IMPORT_PROFILES))
            .setNegativeButton("Cancel",null).show();
    }
    private EditText passwordField(LinearLayout form,String hint){
        EditText field=new EditText(this);field.setHint(hint);field.setSingleLine(true);field.setSaveEnabled(false);
        field.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        field.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(NativeProfileArchive.MAX_PASSWORD)});
        form.addView(field);return field;
    }
    private static char[] passwordChars(EditText field){
        android.text.Editable e=field.getText();char[] result=new char[e.length()];e.getChars(0,e.length(),result,0);return result;
    }
    private void profilePassword(android.net.Uri uri,boolean exporting){
        if(archiveBusy||(!exporting&&!settingsRestoreAllowed()))return;
        LinearLayout form=new LinearLayout(this);form.setOrientation(LinearLayout.VERTICAL);form.setPadding(dp(20),dp(8),dp(20),dp(8));
        EditText password=passwordField(form,"Passphrase (12 or more characters)");
        EditText confirm=exporting?passwordField(form,"Confirm passphrase"):null;
        android.app.AlertDialog dialog=new android.app.AlertDialog.Builder(this).setTitle(exporting?"Protect your profile archive":"Unlock your profile archive")
            .setView(form).setPositiveButton(exporting?"Encrypt & save":"Decrypt & restore",null).setNegativeButton("Cancel",null).create();
        dialog.setOnDismissListener(d->{password.getText().clear();if(confirm!=null)confirm.getText().clear();});
        dialog.setOnShowListener(d->dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            char[] pass=passwordChars(password),again=confirm==null?null:passwordChars(confirm);
            boolean valid=NativeProfileArchive.validPassword(pass)&&(again==null||Arrays.equals(pass,again));
            if(again!=null)Arrays.fill(again,'\0');
            if(!valid){Arrays.fill(pass,'\0');password.setError("Use at least 12 characters and matching passphrases.");return;}
            dialog.dismiss();runProfileArchive(uri,exporting,pass);
        }));
        dialog.show();if(dialog.getWindow()!=null)dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
    }
    private void runProfileArchive(android.net.Uri uri,boolean exporting,char[] pass){
        if(archiveBusy||(!exporting&&!settingsRestoreAllowed())){Arrays.fill(pass,'\0');return;}
        archiveBusy=true;updateLive();
        android.app.AlertDialog progress=new android.app.AlertDialog.Builder(this).setMessage(exporting?"Encrypting profiles…":"Authenticating and validating profiles…").setCancelable(false).show();
        new Thread(()->{
            byte[] clear=null,packet=null;boolean success=false;
            try{
                if(exporting){
                    clear=NativePeerProfiles.archivePayload(this);packet=NativeProfileArchive.seal(clear,pass);
                    try(java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new java.io.IOException();out.write(packet);}
                }else{
                    try(InputStream in=getContentResolver().openInputStream(uri);java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
                        if(in==null)throw new java.io.IOException();byte[] buf=new byte[8192];int n;
                        while((n=in.read(buf))!=-1){if(out.size()+n>NativeProfileArchive.MAX_PACKET)throw new java.io.IOException();out.write(buf,0,n);}packet=out.toByteArray();
                    }
                    clear=NativeProfileArchive.open(packet,pass);
                    NativePeerProfiles.restoreArchive(this,clear,()->!isDestroyed()&&!isFinishing()&&settingsRestoreAllowed());
                }
                success=true;
            }catch(Exception ignored){/* Never expose archive contents, passphrases or parser details. */}
            finally{Arrays.fill(pass,'\0');if(clear!=null)Arrays.fill(clear,(byte)0);if(packet!=null)Arrays.fill(packet,(byte)0);}
            final boolean ok=success;runOnUiThread(()->{
                archiveBusy=false;if(isDestroyed()||isFinishing())return;progress.dismiss();
                if(ok&&!exporting)draft.edit().putBoolean(HOME_RECONFIRM,true).remove(CONFIRMED_HOME).remove(HOME_DNS).commit();
                refresh();
                new android.app.AlertDialog.Builder(this).setTitle(ok?"Complete":"Archive operation refused").setMessage(ok?(exporting?"Encrypted profile archive saved. Keep its passphrase safe.":"Profiles restored. Review enabled tunnels, default exit, DNS, Home route and resave persistent startup before enabling lockdown."):"Check passphrase, archive integrity, profile compatibility and stopped VPN state. No plaintext backup is produced.").setPositiveButton("OK",null).show();
            });
        },"WonheeProfileArchive").start();
    }
    private static final String[] SETTINGS_BOOL={"autoRecovery","rootEgressGuard","rootLocalDiscovery","validationCompat","strictIpGuard","hostsEnabled","blockExternal853"};
    private static final String[] SETTINGS_INT={"bootstrapOption","networkPreference","dnsMode","dnsProvider","dnsAlternate"};
    private static boolean settingsKey(String k){return routingKey(k)||Arrays.asList(SETTINGS_BOOL).contains(k)||Arrays.asList(SETTINGS_INT).contains(k);}
    private static void putSettingsValue(android.content.SharedPreferences.Editor e,String k,Object v){
        if(routingKey(k)){putRoutingValue(e,k,v);return;}
        if(Arrays.asList(SETTINGS_BOOL).contains(k)){if(!(v instanceof Boolean))throw new IllegalArgumentException();e.putBoolean(k,(Boolean)v);return;}
        int limit=k.equals("bootstrapOption")?NativeEndpointBootstrap.OPTIONS.length:k.equals("networkPreference")?NativeUnderlayPolicy.LABELS.length:k.equals("dnsMode")?NativeDnsTransportPolicy.LABELS.length:k.equals("dnsProvider")?NativeProtectedDnsRelay.NAMES.length:k.equals("dnsAlternate")?2:0;
        if(!(v instanceof Integer)||(Integer)v<0||(Integer)v>=limit)throw new IllegalArgumentException();e.putInt(k,(Integer)v);
    }
    private void requestSettingsExport(){
        new android.app.AlertDialog.Builder(this).setTitle("Back up settings")
            .setMessage("Exports routing, DNS, protection preferences and app assignments as JSON. App names and Home CIDR can be private. Tunnel keys, endpoint overrides, HOSTS contents, lockdown snapshot and firewall journals are excluded.")
            .setPositiveButton("Choose destination",(d,b)->{save();startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/json").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"wonhee-settings-v2.json"),EXPORT_SETTINGS);})
            .setNegativeButton("Cancel",null).show();
    }
    private boolean settingsRestoreAllowed(){
        // Draft/profile restore does not remove kernel rules or grant any
        // forwarding authority. Fresh installations may have no stored flags.
        if(NativeAppRoutingService.running()||rootRecoveryBusy||NativeEgressGuard.pending(this))return false;
        try{
            String owner=android.provider.Settings.Secure.getString(getContentResolver(),"always_on_vpn_app");
            String lock=android.provider.Settings.Secure.getString(getContentResolver(),"always_on_vpn_lockdown");
            return owner==null&&(lock==null||"0".equals(lock));
        }catch(RuntimeException e){return false;}
    }
    private void requestSettingsImport(){
        if(!settingsRestoreAllowed()){new android.app.AlertDialog.Builder(this).setMessage("Use Prepare for update first. Restore requires stopped VPN, disabled Android lockdown and no pending guard journal.").setPositiveButton("OK",null).show();return;}
        new android.app.AlertDialog.Builder(this).setTitle("Restore settings?")
            .setMessage("Replaces saved settings only. Import the required WireGuard profiles first; any enabled Home route must be covered. Existing tunnel credentials, HOSTS file, endpoint overrides and saved startup snapshot remain unchanged. Review protection and explicitly save persistent startup again before enabling lockdown.")
            .setPositiveButton("Choose backup",(d,b)->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),IMPORT_SETTINGS)).setNegativeButton("Cancel",null).show();
    }
    private void exportSettings(android.net.Uri uri)throws Exception{
        org.json.JSONObject values=new org.json.JSONObject();
        for(Map.Entry<String,?> entry:draft.getAll().entrySet())if(settingsKey(entry.getKey()))values.put(entry.getKey(),entry.getValue());
        byte[] bytes=new org.json.JSONObject().put("schema",2).put("settings",values).toString(2).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if(bytes.length>1048576)throw new java.io.IOException();
        try(java.io.OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new java.io.IOException();out.write(bytes);}
    }
    private void importSettings(android.net.Uri uri)throws Exception{
        if(!settingsRestoreAllowed())throw new IllegalStateException();
        byte[] bytes;
        try(InputStream in=getContentResolver().openInputStream(uri);java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
            if(in==null)throw new java.io.IOException();byte[] buf=new byte[8192];int n;
            while((n=in.read(buf))!=-1){if(out.size()+n>1048576)throw new java.io.IOException();out.write(buf,0,n);}bytes=out.toByteArray();
        }
        org.json.JSONObject doc=new org.json.JSONObject(new String(bytes,java.nio.charset.StandardCharsets.UTF_8));
        if(doc.length()!=2||!(doc.get("schema") instanceof Integer)||doc.getInt("schema")!=2)throw new IllegalArgumentException();
        org.json.JSONObject values=doc.getJSONObject("settings");
        for(String k:SETTINGS_BOOL)if(!values.has(k))throw new IllegalArgumentException();
        for(String k:SETTINGS_INT)if(!values.has(k))throw new IllegalArgumentException();
        for(String k:new String[]{"default","home","homeCidr","allApps","dnsStrategy","dnsRole"})if(!values.has(k))throw new IllegalArgumentException();
        for(int i=0;i<categories.length;i++)if(!values.has("cat"+i))throw new IllegalArgumentException();
        for(int i=0;i<protocols.length;i++)if(!values.has("proto"+i))throw new IllegalArgumentException();
        android.content.SharedPreferences.Editor e=draft.edit();
        for(String k:draft.getAll().keySet())if(settingsKey(k))e.remove(k);
        e.remove(HOME_DNS);
        for(Iterator<String> it=values.keys();it.hasNext();){String k=it.next();putSettingsValue(e,k,values.get(k));}
        if(!NativeDnsTransportPolicy.supports(values.getInt("dnsProvider"),values.getInt("dnsMode")))throw new IllegalArgumentException();
        boolean guard=values.getBoolean("rootEgressGuard"),strict=values.getBoolean("strictIpGuard"),bridge=values.getBoolean("validationCompat"),discovery=values.getBoolean("rootLocalDiscovery");
        if(guard||strict||bridge||discovery)throw new NativePeerProfiles.Rejected("EXPERIMENTAL_ROOT_DISABLED_RESAVE_STANDARD");
        if(values.getBoolean("home")){String cidr=values.getString("homeCidr");NativePeerProfiles.requireSavedHomeRoute(this,cidr);e.putString(CONFIRMED_HOME,cidr);}
        if(!settingsRestoreAllowed()||!e.commit())throw new java.io.IOException();
        draftReady=false;recreate();
    }
    // Guided setup is explicit; it never changes Android secure settings,
    // starts a VPN automatically, removes firewall rules or edits tunnel profiles.
    private String vpnSwitchStatus(){
        try{return NativeGuardLifecycle.switchState(
            android.provider.Settings.Secure.getString(getContentResolver(),"always_on_vpn_app"),
            android.provider.Settings.Secure.getString(getContentResolver(),"always_on_vpn_lockdown"),getPackageName());}
        catch(RuntimeException e){return "Android VPN owner is not readable by this app; live service or owned-root audit will verify shutdown.";}
    }
    private void disconnectFromDashboard(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        beginDisconnect();
    }
    private void finishDisconnect(){
        if(rootRecoveryBusy||NativeAppRoutingService.running()||!NativeEgressGuard.pending(this)||disconnectInProgress)return;
        beginDisconnect();
    }
    private void beginDisconnect(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        // Normal Disconnect already expresses intent to stop. For persistent
        // protection or retained offline guard, explain release before proceeding.
        if("OFF".equals(NativeAppRoutingService.disconnectState())){
            authorizeDisconnect();return;
        }
        new android.app.AlertDialog.Builder(this).setTitle("Disconnect Wonhee?")
            .setMessage("Wonhee will suspend its recovery monitor and remove only its verified owned firewall rules. If Android persistent protection is enabled, turn OFF both Always-on VPN and Block connections without VPN in Android VPN settings. Normal networking may resume without VPN protection. Your saved settings stay intact.\n\n"+vpnSwitchStatus())
            .setPositiveButton("Disconnect",(d,b)->authorizeDisconnect()).setNegativeButton("Keep protected",null).show();
    }
    private void authorizeDisconnect(){
        if(!NativeRecoveryMonitor.pauseForDisconnect(this)){
            notice.setText("Disconnect refused · could not persist recovery suspension. No firewall rules removed.");return;
        }
        disconnectInProgress=true;
        continueDisconnect(true);
    }
    private void continueDisconnect(boolean openSettings){
        if(!disconnectInProgress||rootRecoveryBusy)return;
        rootRecoveryBusy=true;updateLive();notice.setText("Disconnecting · verifying Android VPN state…");
        new Thread(()->{
            String result;
            boolean settingsRequired=false;
            try{
                String live=NativeAppRoutingService.disconnectState();
                boolean pending=NativeEgressGuard.pending(this);
                // No root request for Standard without an existing owned journal.
                boolean allowed=pending?NativeEgressGuard.rootDisconnectSwitchesOff(this):"OFF".equals(live);
                android.util.Log.i("WonheeAppRouting","DISCONNECT CHECK — service="+NativeAppRoutingService.running()+" live="+live+" ownedJournal="+pending+" releaseAllowed="+allowed);
                if("PERSISTENT".equals(live)||(NativeAppRoutingService.running()&&!allowed)||(pending&&!allowed)){
                    settingsRequired=true;result="Disconnect paused · Android protection still enabled or could not be verified off. Recovery monitor paused.";
                }else{
                    if(NativeAppRoutingService.running())startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.STOP));
                    long until=android.os.SystemClock.elapsedRealtime()+30000;
                    while(NativeAppRoutingService.running()&&android.os.SystemClock.elapsedRealtime()<until)Thread.sleep(200);
                    if(NativeAppRoutingService.running()||!NativeRecoveryMonitor.pausedForDisconnect(this))throw new IllegalStateException("STOP_NOT_CONFIRMED");
                    if(NativeEgressGuard.pending(this))NativeEgressGuard.recoverForDisconnect(this,()->!NativeAppRoutingService.running()&&NativeRecoveryMonitor.pausedForDisconnect(this)&&NativeEgressGuard.rootDisconnectSwitchesOff(this));
                    if(NativeAppRoutingService.running()||NativeEgressGuard.pending(this))throw new IllegalStateException("STOP_NOT_CONFIRMED");
                    result="Wonhee service stopped · recovery paused · no owned guard journal. Android may take a moment to remove the VPN network.";
                }
            }catch(Exception e){android.util.Log.w("WonheeAppRouting","DISCONNECT CLEANUP — "+e.getClass().getSimpleName());result="Disconnect not confirmed · recovery remains paused. Retry Disconnect or inspect owned guard. Do not flush firewall.";}
            final String message=result;final boolean needsSettings=settingsRequired;
            runOnUiThread(()->{
                rootRecoveryBusy=false;if(isDestroyed()||isFinishing()){disconnectInProgress=false;return;}
                notice.setText(message);
                if(needsSettings&&openSettings){
                    returningFromVpnSettings=true;
                    try{startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));}
                    catch(RuntimeException e){returningFromVpnSettings=false;disconnectInProgress=false;}
                }else disconnectInProgress=false;
                updateLive();
            });
        },"WonheeIntentionalDisconnect").start();
    }
    private boolean canStageStandard(){
        return !NativeAppRoutingService.running()&&!rootRecoveryBusy&&!disconnectInProgress
            &&!archiveBusy&&!NativeEgressGuard.pending(this);
    }
    private void chooseEverydayVpn(){
        if(!canStageStandard()){
            String reason=NativeEgressGuard.pending(this)?"A retained firewall journal must be resolved with Finish disconnect.":"Stop the current connection and finish any maintenance first.";
            new android.app.AlertDialog.Builder(this).setMessage(reason).setPositiveButton("OK",null).show();return;
        }
        // Draft-only, just like the mode dropdown. The hidden Android owner
        // setting cannot gate editing a draft. No kernel cleanup or start.
        new android.app.AlertDialog.Builder(this).setTitle("Select Standard for next connection?")
            .setMessage("Standard does not install a root firewall. Turn off both Android VPN switches before an ordinary manual connection. This only changes the next-connection draft; your saved persistent startup configuration is preserved and may still be used by Android Always-on. To use Standard with Android lockdown, select Standard here, then explicitly set up persistent protection again. Normal networking may resume if VPN protection stops.")
            .setPositiveButton("Select Standard",(d,b)->{
                if(!canStageStandard()){notice.setText("Mode selection refused · service or cleanup state changed");return;}
                if(!NativeRecoveryMonitor.pauseForDisconnect(this)){notice.setText("Mode selection refused · recovery suspension not saved");return;}
                protectionMode.setSelection(PROTECT_OFF);
                rootLocalDiscovery.setChecked(false);
                save();updateLive();showPage(0);
                notice.setText("Standard selected for next manual Connect. Saved persistent configuration unchanged; check Android VPN switches.");
            }).setNegativeButton("Cancel",null).show();
    }
    private void prepareStockUpdate(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        new android.app.AlertDialog.Builder(this).setTitle("Prepare stock Android update")
            .setMessage("Only for a stock, locked-bootloader device that has never used Wonhee root protection. Turn off Always-on and Block connections without VPN in Android Settings. This suspends recovery and checks app state only; the workstation installer independently verifies system VPN switches, stock boot indicators and absence of a guard journal. No root access requested.")
            .setPositiveButton("Stop and check",(d,b)->{
                if(rootGuardSelected()||NativeEgressGuard.pending(this)){notice.setText("Stock update refused · use rooted update preparation");return;}
                if(!NativeRecoveryMonitor.pauseForDisconnect(this)){notice.setText("Recovery suspension not persisted");return;}
                if(NativeAppRoutingService.running()){
                    disconnectInProgress=true;continueDisconnect(true);return;
                }
                notice.setText("Stock app-state check complete · no running service or guard journal. Android switches and stock device state must be checked by workstation installer.");
                showPage(0);
            }).setNegativeButton("Cancel",null).show();
    }
    private void prepareForUpdate(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        new android.app.AlertDialog.Builder(this).setTitle("Prepare rooted update")
            .setMessage("For rooted or previously rooted devices only. VPN protection will be interrupted. Turn off both Android VPN switches. Wonhee will suspend recovery, verify the settings using a read-only root check, stop, recover only exact journaled rules if necessary and audit both firewall families. Your profiles and saved settings stay intact. Keep a trusted network or stay offline during maintenance.")
            .setPositiveButton("Stop and verify",(d,b)->{
                if(!NativeRecoveryMonitor.pauseForDisconnect(this)){maintenanceReceipt="Recovery suspension not persisted";updateLive();return;}
                finishUpdatePreparation();
            }).setNegativeButton("Cancel",null).show();
    }
    private void finishUpdatePreparation(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        rootRecoveryBusy=true;maintenanceReceipt="Checking Android switches and firewall…";updateLive();
        new Thread(()->{
            String result;boolean settingsRequired=false;
            try{
                if(!NativeEgressGuard.rootMaintenanceSwitchesOff(this)){
                    settingsRequired=true;throw new IllegalStateException("ANDROID_SWITCHES_UNCONFIRMED");
                }
                if(NativeAppRoutingService.running())startService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.STOP));
                long until=android.os.SystemClock.elapsedRealtime()+30000;
                while(NativeAppRoutingService.running()&&android.os.SystemClock.elapsedRealtime()<until)Thread.sleep(250);
                if(NativeAppRoutingService.running()||!NativeRecoveryMonitor.pausedForDisconnect(this)||!NativeEgressGuard.rootMaintenanceSwitchesOff(this))throw new IllegalStateException("STOP_NOT_CONFIRMED");
                if(NativeEgressGuard.pending(this))NativeEgressGuard.recoverForDisconnect(this,()->!NativeAppRoutingService.running()&&NativeRecoveryMonitor.pausedForDisconnect(this)&&NativeEgressGuard.rootDisconnectSwitchesOff(this));
                NativeEgressGuard.verifyUpdateFirewallClean(this);
                if(NativeAppRoutingService.running()||!NativeEgressGuard.rootMaintenanceSwitchesOff(this)||NativeEgressGuard.pending(this))throw new IllegalStateException("STATE_CHANGED");
                result="Ready for update · stopped, both firewall families checked. Installer must recheck before installation.";
            }catch(Exception e){result="Not ready for update · Android settings, root permission or firewall cleanup unconfirmed. Disable both Android VPN switches, then retry. Do not uninstall or flush firewall.";}
            final String message=result;final boolean needsSettings=settingsRequired;
            runOnUiThread(()->{
                rootRecoveryBusy=false;if(isDestroyed()||isFinishing())return;
                maintenanceReceipt=message;notice.setText(message);updateLive();
                android.app.AlertDialog.Builder dialog=new android.app.AlertDialog.Builder(this).setTitle("Update preparation result").setMessage(message);
                if(needsSettings)dialog.setPositiveButton("VPN settings",(d,b)->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS))).setNegativeButton("Close",null);
                else dialog.setPositiveButton("OK",null);
                dialog.show();
            });
        },"WonheeUpdatePreparation").start();
    }
    private String healthReport(){
        android.content.SharedPreferences p=getSharedPreferences(NativeAppRoutingService.PREFS,MODE_PRIVATE);
        long age=android.os.SystemClock.elapsedRealtime()-p.getLong("heartbeat",0);
        boolean live=NativeAppRoutingService.running()&&age>=0&&age<=8000;
        String state=p.getString("state","IDLE");
        if(!NativeGuardLifecycle.liveState(state)&&!"STOPPED".equals(state)&&!"FAILED".equals(state)&&!"IDLE".equals(state))state="UNKNOWN";
        String installedVersion="Version unavailable";
        try{installedVersion=getPackageManager().getPackageInfo(getPackageName(),0).versionName;}catch(android.content.pm.PackageManager.NameNotFoundException ignored){}
        StringBuilder out=new StringBuilder("Wonhee VPN "+installedVersion+" · local health report\n").append(new java.util.Date())
            .append("\nAndroid SDK: ").append(android.os.Build.VERSION.SDK_INT)
            .append("\nUID: ").append(android.os.Process.myUid())
            .append("\nService running: ").append(NativeAppRoutingService.running())
            .append("\nLive disconnect state: ").append(NativeAppRoutingService.disconnectState())
            .append("\nIntentional disconnect pause: ").append(NativeRecoveryMonitor.pausedForDisconnect(this))
            .append("\nFresh heartbeat: ").append(live)
            .append("\nRecorded state: ").append(state)
            .append("\nLockdown reported (fresh only): ").append(live&&p.getBoolean("androidLockdown",false))
            .append("\nStandard lockdown capture (fresh active only): ").append(live&&"ACTIVE".equals(state)&&p.getBoolean("standardLockdownProof",false))
            .append("\nSaved startup: ").append(NativeLockdownSnapshot.present(this))
            .append("\nGuard journal present: ").append(NativeEgressGuard.pending(this))
            .append("\nGuard verified (fresh only): ").append(live&&"ACTIVE".equals(state)&&p.getString("egressGuardStatus","").startsWith("Verified"))
            .append("\nPhysical validation mismatch (fresh active only): ").append(live&&"ACTIVE".equals(state)&&p.getBoolean("wifiValidationMismatch",false))
            .append("\nAndroid VPN validation (fresh active only): ").append(live&&"ACTIVE".equals(state)?p.getString("vpnAndroidValidation","Unknown"):"Unknown")
            .append("\nValidation DNS bridge (fresh active only): ").append(live&&"ACTIVE".equals(state)?(p.getString("validationStatus","Off").equals("Off")?"Off":"Configured; see Protection"):"Unknown")
            .append("\nProtected HTTPS check (fresh active only): ").append(live&&"ACTIVE".equals(state)?p.getString("protectedWebTest","Not tested"):"Not active")
            .append("\nRemembered LAN saved: ").append(NativeTrustedLan.saved(this))
            .append("\nLocal LAN (fresh active only): ").append(live&&"ACTIVE".equals(state)?p.getString("localLanStatus","Not reported"):"Not active")
            .append("\nPhysical network (fresh active only): ").append(live&&"ACTIVE".equals(state)?p.getString("underlay","Unknown"):"Not active")
            .append("\nHome peer available (fresh active only): ").append(live&&"ACTIVE".equals(state)&&(p.getInt("readyPeerMask",0)&4)!=0)
            .append("\nValidation losses (last recorded): ").append(p.getLong("validationLosses",0))
            .append("\nDNS provider index: ").append(p.getInt("dnsActiveProvider",-1))
            .append("\nDNS transport index: ").append(p.getInt("dnsActiveMode",-1))
            .append("\nDNS strategy index: ").append(p.getInt("dnsActiveStrategy",-1))
            .append("\nBlocked DNS (last recorded): ").append(p.getLong("blocked",0))
            .append("\nNetwork migrations: ").append(p.getLong("networkMigrations",0))
            .append("\nLast recovery duration ms: ").append(p.getLong("lastRecoveryMs",0))
            .append("\n\n").append(NativeBootAudit.summary(this)).append("\n\n").append(NativeRecoveryMonitor.summary(this))
            .append("\n\nNo tunnel keys, endpoints, raw packet data, app inventory or raw status included. Historical receipts are not current protection proof.\n");
        return out.toString();
    }
    private void guidePersistentProtection(){
        if(NativeAppRoutingService.running()||rootRecoveryBusy)return;
        new android.app.AlertDialog.Builder(this).setTitle("Set up Standard persistent protection")
            .setMessage("Turn off both Android VPN switches and stop Wonhee first. This explicitly replaces any saved startup configuration with Standard. No root access is requested. All-app capture and automatic recovery will be selected. Your tunnels and routing are preserved. Android may block apps while connecting. After saving, enable Always-on VPN and Block connections without VPN in Android Settings. No VPN starts here.")
            .setPositiveButton("Prepare",(d,b)->preparePersistentProtection())
            .setNegativeButton("Cancel",null).show();
    }
    private void preparePersistentProtection(){
        if(NativeAppRoutingService.running()||rootRecoveryBusy)return;
        if(NativeEgressGuard.pending(this)){
            new android.app.AlertDialog.Builder(this).setTitle("Legacy firewall recovery required").setMessage("Resolve the retained owned firewall journal offline before saving Standard. No rules have been changed.").setPositiveButton("OK",null).show();
            return;
        }
        saveGuidedPersistentProtection();
    }
    private void saveGuidedPersistentProtection(){
        boolean oldReady=draftReady,oldAll=allApps.isChecked(),oldAuto=autoRecovery.isChecked(),oldDiscovery=rootLocalDiscovery.isChecked();
        int oldMode=protection();
        draftReady=false;guidedSelection=true;
        try{
            allApps.setChecked(true);
            autoRecovery.setChecked(true);
            protectionMode.setSelection(PROTECT_OFF);
            rootLocalDiscovery.setChecked(false);rootLocalDiscovery.setEnabled(false);
            clearLanApproval();
            Intent config=makeIntent();
            if(!NativeLockdownSnapshot.eligible(config))throw new IllegalArgumentException();
            confirmHomeSelection();
            NativeLockdownSnapshot.save(this,config);
            save();
        }catch(Exception e){
            protectionMode.setSelection(oldMode);allApps.setChecked(oldAll);autoRecovery.setChecked(oldAuto);
            rootLocalDiscovery.setChecked(oldDiscovery);rootLocalDiscovery.setEnabled(discoveryAllowed());
            new android.app.AlertDialog.Builder(this).setTitle("Setup refused").setMessage(preflightReason(e)).setPositiveButton("OK",null).show();
            return;
        }finally{guidedSelection=false;draftReady=oldReady;updateLive();}
        NativeRecoveryMonitor.enable(this);updateLive();showPage(3);
        new android.app.AlertDialog.Builder(this).setTitle("Persistent protection ready")
            .setMessage("1. In Android VPN settings choose this Wonhee installation.\n2. Enable Always-on VPN and Block connections without VPN.\n3. Return to Wonhee; if it does not connect, use Retry persistent connection.\n\nThe recovery monitor arms after verified ACTIVE lockdown. Exempt Wonhee from battery optimization if Android delays background recovery.")
            .setPositiveButton("VPN settings",(d,b)->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS))).setNegativeButton("Later",null).show();
    }
    private void retryPersistentConnection(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        if(NativeAppRoutingService.running()){showPage(4);return;}
        if(!NativeLockdownSnapshot.present(this)){guidePersistentProtection();return;}
        if(VpnService.prepare(this)!=null){
            new android.app.AlertDialog.Builder(this).setMessage("Enable Always-on VPN and Block connections without VPN for Wonhee first.").setPositiveButton("VPN settings",(d,b)->startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS))).setNegativeButton("Cancel",null).show();return;
        }
        try{if(!NativeRecoveryMonitor.resumeAfterExplicitConnect(this))throw new IllegalStateException("Recovery resume not saved");startForegroundService(new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.MANUAL_LOCKDOWN_RETRY));showPage(0);}
        catch(RuntimeException e){new android.app.AlertDialog.Builder(this).setMessage("Android refused recovery start: "+e.getClass().getSimpleName()).setPositiveButton("OK",null).show();}
    }
    private String topologyName(){
        if(singleExit.isChecked()&&home.isChecked())return "Choose a valid connection type";
        return singleExit.isChecked()?"Exit A only":home.isChecked()?"Exit A + B + Home":"Exit A + B";
    }
    private String setupProblem(){
        if(!profileInventoryReady)return "ENCRYPTED_STORE_UNAVAILABLE";
        return NativeRoutingSafety.setupProblem(singleExit.isChecked(),home.isChecked(),rootGuardSelected(),
            profilePresent[0],profilePresent[1],profilePresent[2],
            !draft.getBoolean(HOME_RECONFIRM,false)&&!homeCidr.getText().toString().trim().isEmpty(),
            fallback.getSelectedItemPosition(),dnsRole.getSelectedItemPosition());
    }
    private void chooseTopology(){
        if(NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy)return;
        new android.app.AlertDialog.Builder(this).setTitle("Choose your connection")
            .setItems(new String[]{"Exit A only · Standard, one profile","Exit A + B · two Internet profiles","Exit A + B + Home · three profiles and confirmed Home networks"},(d,i)->{
                if(i==0&&rootGuardSelected()){
                    new android.app.AlertDialog.Builder(this).setTitle("Single tunnel needs Standard")
                        .setMessage("This preview requires two Internet exits for Enhanced protection. Choose Standard explicitly in Protection, or choose two exits. Existing root protection is not changed automatically.")
                        .setPositiveButton("Protection",(x,y)->showPage(3)).setNegativeButton("Cancel",null).show();return;
                }
                String description=i==0?"Only Exit A is enabled. Default Internet and managed DNS will use Exit A. Explicit Exit B rules remain blocked, not reassigned.":i==1?"Enable both Internet exits. Home stays saved but inactive. Existing routing and DNS choices remain.":"Enable both Internet exits and Home. Confirm private Home networks before connecting. No Internet traffic uses Home.";
                new android.app.AlertDialog.Builder(this).setTitle("Confirm connection type").setMessage(description).setPositiveButton("Use this connection",(x,y)->{
                    boolean old=draftReady;draftReady=false;
                    try{singleExit.setChecked(i==0);home.setChecked(i==2);if(i==0){fallback.setSelection(0);dnsRole.setSelection(0);}save();}
                    finally{draftReady=old;}
                    showPage(1);updateLive();
                }).setNegativeButton("Cancel",null).show();
            }).setNegativeButton("Cancel",null).show();
    }
    private void guidedConnection(){
        if(NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy)return;
        String problem=setupProblem();
        if(problem.equals("CHOOSE_ONE_TOPOLOGY")){chooseTopology();return;}
        if(problem.equals("SINGLE_REQUIRES_STANDARD")){showPage(3);showSetupFailure(new NativePeerProfiles.Rejected(problem));return;}
        if(problem.endsWith("/PROFILE_MISSING")){
            int slot=problem.startsWith("exit-a/")?0:problem.startsWith("exit-b/")?1:2;
            showPage(1);new android.app.AlertDialog.Builder(this).setTitle("Import "+NativePeerProfiles.SLOTS[slot])
                .setMessage("Your chosen connection requires this WireGuard profile. Import its configuration file, or explicitly choose a different connection type.")
                .setPositiveButton("Import",(d,b)->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),IMPORT+slot))
                .setNeutralButton("Connection type",(d,b)->chooseTopology()).setNegativeButton("Cancel",null).show();return;
        }
        if(problem.equals("HOME_CONFIRMATION_REQUIRED")){showPage(1);pickHomeRoute();return;}
        if(!problem.isEmpty()){showSetupFailure(new NativePeerProfiles.Rejected(problem));return;}
        showPage(1);new android.app.AlertDialog.Builder(this).setTitle("Connection setup")
            .setMessage(topologyName()+" is configured. Review your connection type, or return Home and Connect. Android Private DNS must be Off for this preview. Persistent Android lockdown is set up separately after the first connection test.")
            .setPositiveButton("Connect",(d,b)->{showPage(0);connectFromDashboard();}).setNeutralButton("Connection type",(d,b)->chooseTopology()).setNegativeButton("Review",null).show();
    }
    private void connectFromDashboard(){
        if(rootRecoveryBusy||disconnectInProgress)return;
        if(!setupProblem().isEmpty()){guidedConnection();return;}
        try{
            makeIntent();confirmHomeSelection();save();
            if(!"off".equals(android.provider.Settings.Global.getString(getContentResolver(),"private_dns_mode")))
                throw new NativePeerProfiles.Rejected("PRIVATE_DNS_NOT_OFF");
            Intent consent=VpnService.prepare(this);if(consent!=null)startActivityForResult(consent,VPN);else launch();
        }catch(Exception e){showSetupFailure(e);}
    }
    private void showProfileAudit(){
        String audit=NativePeerProfiles.audit(this,draft.getBoolean(HOME_RECONFIRM,false)?"":draft.getString(CONFIRMED_HOME,""));
        String draftStatus="Current setup: ";
        try{makeIntent();draftStatus+="valid (offline)";}
        catch(Exception e){String code=e instanceof NativePeerProfiles.Rejected?((NativePeerProfiles.Rejected)e).code:"SETUP_VALIDATION_REFUSED";draftStatus+=code.matches("[A-Za-z0-9_/-]{1,160}")?code:"SETUP_VALIDATION_REFUSED";}
        String savedStatus="Saved persistent setup: not configured";
        if(NativeLockdownSnapshot.present(this)){
            try{Intent saved=NativeLockdownSnapshot.restore(this);NativePeerProfiles.validateOffline(this,saved);savedStatus="Saved persistent setup: valid (offline)";}
            catch(Exception|LinkageError e){String code=e instanceof NativePeerProfiles.Rejected?((NativePeerProfiles.Rejected)e).code:"SAVED_CONFIGURATION_REFUSED";savedStatus="Saved persistent setup: "+(code.matches("[A-Za-z0-9_/-]{1,160}")?code:"SAVED_CONFIGURATION_REFUSED");}
        }
        String report=audit+"\n\n"+draftStatus+"\n"+savedStatus+"\nOffline checks only; no network or configuration changes.";
        android.util.Log.i("WonheeProfileAudit",report);
        new android.app.AlertDialog.Builder(this).setTitle("Saved profile integrity").setMessage(report).setPositiveButton("OK",null).show();
    }
    private void showSetupFailure(Exception e){
        String reason=preflightReason(e);
        String diagnostic=e instanceof NativePeerProfiles.Rejected?((NativePeerProfiles.Rejected)e).code:"SETUP_VALIDATION_REFUSED";
        android.util.Log.i("WonheeAppRouting","SETUP REFUSED — "+(diagnostic.matches("[A-Za-z0-9_/-]{1,160}")?diagnostic:"SETUP_VALIDATION_REFUSED"));
        notice.setText("Connection refused · "+reason);
        android.app.AlertDialog.Builder dialog=new android.app.AlertDialog.Builder(this).setTitle("Connection needs attention").setMessage(reason);
        if(e instanceof NativePeerProfiles.Rejected&&((NativePeerProfiles.Rejected)e).code.equals("PRIVATE_DNS_NOT_OFF"))
            dialog.setPositiveButton("Network settings",(d,b)->startActivity(new Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS)));
        else dialog.setPositiveButton("Review setup",(d,b)->showPage(1));
        if(NativeLockdownSnapshot.present(this)&&!NativeEgressGuard.pending(this)&&!NativeAppRoutingService.running())dialog.setNeutralButton("Retry saved connection",(d,b)->retryPersistentConnection());
        else dialog.setNeutralButton("Protection",(d,b)->showPage(3));
        dialog.setNegativeButton("Close",null).show();
    }
    private static String failureGuidance(String report){
        if(report.contains("PRIVATE_DNS_NOT_OFF")||report.contains("PRIVATE_DNS_CHANGED")||report.contains("private-dns-changed"))return "Android Private DNS must be Off for this preview. Open Android network settings, then retry.";
        if(report.contains("EXISTING_VPN_ACTIVE"))return "Another VPN is active. Stop it before connecting Wonhee; check Android VPN settings.";
        if(report.contains("PEER_HANDSHAKE_TIMEOUT"))return "One or more required Internet tunnels did not authenticate. Check the peer status, endpoint, connection and router/server configuration. Home alone may be unavailable without blocking the Internet exits.";
        if(report.contains("SECURE_BOOTSTRAP_FAILED"))return "Secure endpoint lookup failed. Check the network and the configured endpoint; no insecure lookup or fallback was used.";
        if(report.contains("NO_ELIGIBLE_PHYSICAL_NETWORK"))return "No eligible Wi-Fi or cellular network was found. Check connectivity and firewall permissions.";
        if(report.contains("LOCKDOWN_SWITCHES_NOT_ENABLED"))return "Saved persistent protection requires Android Always-on VPN and Block connections without VPN. Enable both in Android VPN settings, or use ordinary Connect with both off. No persistent capture was started.";
        if(report.contains("saved lockdown configuration")||report.contains("LOCKDOWN"))return "Check the saved configuration and Android Always-on VPN / Block connections without VPN settings. Do not disable protection to bypass a failure.";
        if(report.contains("EGRESS")||report.contains("root-egress"))return "Root firewall protection could not be verified. Inspect the owned guard under Protection; do not clear app data or bypass the guard.";
        if(report.contains("HOME_CIDR")||report.contains("home-route"))return "Check the confirmed Home networks and imported Home profile under Tunnels.";
        if(report.contains("VPN_PERMISSION_REQUIRED"))return "Android VPN permission is required. Return to Home and Connect.";
        return "Wonhee could not verify this connection. Review the exact reason below before retrying. No automatic change to your configuration was made.";
    }
    private void chooseLocalLan(){
        if(NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy||disconnectInProgress)return;
        if(approvedLan!=null){
            new android.app.AlertDialog.Builder(this).setTitle("Local network approval")
                .setMessage("Approved range: "+approvedLanRanges+". Turn off direct local access, or forget the saved range as well.")
                .setPositiveButton("Turn off",(d,b)->{if(!NativeTrustedLan.forget(this)){notice.setText("Could not forget remembered approval.");return;}clearLanApproval();updateLive();})
                .setNeutralButton("Forget this range",(d,b)->{
                    SortedSet<String> saved=savedLanRanges();saved.remove(approvedLanRanges);
                    if(NativeTrustedLan.forget(this)&&draft.edit().putStringSet(SAVED_LAN_RANGES,saved).commit()){clearLanApproval();updateLive();}
                }).setNegativeButton("Keep approval",null).show();return;
        }
        if(rootGuardSelected()||!allApps.isChecked()){
            new android.app.AlertDialog.Builder(this).setMessage("Local LAN access requires Standard Mode and all-app capture. Turn off Android Always-on and Block connections without VPN before manual Connect.").setPositiveButton("OK",null).show();return;
        }
        android.net.ConnectivityManager cm=getSystemService(android.net.ConnectivityManager.class);
        final NativeLocalLanLink link=NativeLocalLanLink.unique(cm);
        if(link==null){
            new android.app.AlertDialog.Builder(this).setMessage("No unique validated private IPv4 Wi-Fi link with a connected route. Saved ranges remain available when you connect to Wi-Fi. Local access remains off.").setPositiveButton("OK",null).show();return;
        }
        List<String> presets=new ArrayList<>(savedLanRanges());
        List<String> choices=new ArrayList<>();choices.add("Current Wi-Fi / enter range");choices.addAll(presets);
        android.app.AlertDialog.Builder picker=new android.app.AlertDialog.Builder(this).setTitle("Select a LAN to approve")
            .setItems(choices.toArray(new String[0]),(d,i)->approveLocalLan(cm,link,i==0?link.ranges:presets.get(i-1),i!=0))
            .setNegativeButton("Cancel",null);
        if(!presets.isEmpty())picker.setNeutralButton("Forget saved LANs",(d,b)->new android.app.AlertDialog.Builder(this)
            .setMessage("Remove all saved LAN range presets? No VPN or firewall changes.")
            .setPositiveButton("Forget",(x,y)->{if(NativeTrustedLan.forget(this)&&draft.edit().remove(SAVED_LAN_RANGES).commit()){clearLanApproval();updateLive();}})
            .setNegativeButton("Cancel",null).show());
        picker.show();
    }
    private void approveLocalLan(android.net.ConnectivityManager cm,NativeLocalLanLink link,String initial,boolean savedPreset){
        EditText ranges=new EditText(this);ranges.setSingleLine(false);ranges.setSaveEnabled(false);
        ranges.setText(initial);
        ranges.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(128)});
        CheckBox remember=new CheckBox(this);remember.setText("Save range");remember.setChecked(savedPreset);
        CheckBox trust=new CheckBox(this);trust.setText("Remember this Wi-Fi");trust.setChecked(false);trust.setEnabled(android.os.Build.VERSION.SDK_INT>=31);
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(16),0,dp(16),0);content.addView(ranges);content.addView(remember);content.addView(trust);
        TextView identityStatus=new TextView(this);identityStatus.setTextColor(INK);identityStatus.setTextSize(14);content.addView(identityStatus);
        android.app.AlertDialog dialog=new android.app.AlertDialog.Builder(this).setTitle("Allow local devices?")
            .setMessage("Wi-Fi: "+link.ranges+"\nLAN traffic is direct, not encrypted. Remembering Wi-Fi uses optional precise location permission to recognize this access point while a manually started VPN is running, including returning home. It replaces the previous remembered network. No GPS updates or tracking.")
            .setView(content).setPositiveButton("Approve",null).setNegativeButton("Cancel",null).create();
        dialog.setOnShowListener(d->dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                if(NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy||disconnectInProgress||rootGuardSelected()||!allApps.isChecked()||!link.same(NativeLocalLanLink.unique(cm)))throw new IllegalArgumentException();
                String value=NativeHomeRoutes.normalize(ranges.getText().toString());
                new NativeLocalLanPolicy.Scope(link.network.getNetworkHandle(),1,value,link.ranges,home.isChecked()?homeCidr.getText().toString().trim():"");
                if(trust.isChecked()&&!NativeTrustedLan.permission(this)){
                    if(android.os.Build.VERSION.SDK_INT>=31)requestPermissions(new String[]{android.Manifest.permission.ACCESS_FINE_LOCATION,android.Manifest.permission.ACCESS_COARSE_LOCATION},8350);
                    identityStatus.setText("Grant precise location, then tap Approve again; or uncheck Remember this Wi-Fi.");return;
                }
                if(remember.isChecked()||trust.isChecked()){
                    SortedSet<String> saved=savedLanRanges();saved.add(value);
                    if(saved.size()>12||!draft.edit().putStringSet(SAVED_LAN_RANGES,saved).commit())throw new IllegalArgumentException();
                }
                if(!observeLan(link,cm))throw new IllegalArgumentException();
                if(trust.isChecked()){
                    String reason=NativeTrustedLan.enroll(this,link,value);
                    if(reason!=null){clearLanApproval();identityStatus.setText(reason+". Uncheck Remember this Wi-Fi to approve once.");return;}
                }
                approvedLan=link;approvedLanRanges=value;rememberLan=remember.isChecked()||trust.isChecked();trustedLan=trust.isChecked();updateLive();dialog.dismiss();
            }catch(IllegalArgumentException e){ranges.setError("Use connected private IPv4 ranges with no Home overlap. Check Wi-Fi and mode; at most 12 saved ranges.");}
        }));
        dialog.show();
    }
    private Intent makeIntent()throws Exception{
        String setup=setupProblem();if(!setup.isEmpty())throw new NativePeerProfiles.Rejected(setup);
        if(protection()<PROTECT_OFF||protection()>PROTECT_STRICT)throw new NativePeerProfiles.Rejected("INVALID_PROTECTION_MODE");
        if(bridgeSelected()&&(!rootGuardSelected()||dnsStrategy.getSelectedItemPosition()!=NativeAppRoutingPolicy.DNS_STRICT))throw new NativePeerProfiles.Rejected("VALIDATION_REQUIRES_ROOT_GUARD_AND_STRICT_DNS");
        if(NativeEgressGuard.pending(this)&&!NativeAppRoutingService.running())throw new NativePeerProfiles.Rejected("EGRESS_JOURNAL_PENDING_RECOVER_OFFLINE");
        if(rootGuardSelected()&&!allApps.isChecked())throw new NativePeerProfiles.Rejected("EGRESS_REQUIRES_ALL_APP_CAPTURE");
        if(!NativeDnsTransportPolicy.supports(dnsProvider.getSelectedItemPosition(),dnsMode.getSelectedItemPosition()))throw new IllegalArgumentException("unsupported DNS combination");
        boolean useHome=home.isChecked(),single=singleExit.isChecked();String cidr=homeCidr.getText().toString().trim();
        if(single&&(useHome||rootGuardSelected()||fallback.getSelectedItemPosition()!=0||dnsRole.getSelectedItemPosition()!=0))
            throw new NativePeerProfiles.Rejected("SINGLE_REQUIRES_STANDARD_EXIT_A");
        int requestedCount=NativeRoutingSafety.peerCount(single,useHome,rootGuardSelected());
        int[] cat=new int[categories.length],proto=new int[protocols.length];String[] ips=new String[3];
        for(int i=0;i<cat.length;i++)cat[i]=value(categories[i]);
        for(int i=0;i<proto.length;i++)proto[i]=value(protocols[i]);
        for(int i=0;i<3;i++)ips[i]=overrides[i].getText().toString().trim();
        int def=fallback.getSelectedItemPosition();
        String homeDns=useHome?draft.getString(HOME_DNS,""):"";
        if(useHome){NativePeerProfiles.requireSavedHomeRoute(this,cidr);NativePeerProfiles.requireSavedHomeDns(this,cidr,homeDns);}
        NativeAppRoutingPolicy.forHomeRanges(useHome?cidr:null,def,cat,proto,requestedCount);
        // A remembered approval is optional: if no longer eligible, don't
        // prevent an otherwise valid VPN-only manual connection.
        if(trustedLan&&approvedLan!=null){
            boolean allowed=manualLanDraftEligible()&&lanObserver!=null&&approvedLan.same(NativeLocalLanLink.unique(getSystemService(android.net.ConnectivityManager.class)));
            if(allowed)try{new NativeLocalLanPolicy.Scope(approvedLan.network.getNetworkHandle(),1,approvedLanRanges,approvedLan.ranges,useHome?cidr:"");}
            catch(IllegalArgumentException e){allowed=false;}
            if(!allowed){clearLanApproval();lanRestoreReason="Approved Wi-Fi or scope changed before Connect";}
        }
        if(approvedLan!=null){
            if(rootGuardSelected()||!allApps.isChecked())throw new NativePeerProfiles.Rejected("LAN_MANUAL_STANDARD_ONLY");
            if(lanObserver==null||!approvedLan.same(NativeLocalLanLink.unique(getSystemService(android.net.ConnectivityManager.class))))
                throw new NativePeerProfiles.Rejected("LAN_LINK_CHANGED");
            try{new NativeLocalLanPolicy.Scope(approvedLan.network.getNetworkHandle(),1,approvedLanRanges,approvedLan.ranges,useHome?cidr:"");}
            catch(IllegalArgumentException e){throw new NativePeerProfiles.Rejected("LAN_SCOPE_REFUSED");}
        }
        List<AppRow> selected=new ArrayList<>();for(AppRow r:apps)if(allApps.isChecked()?(r.category.getSelectedItemPosition()!=r.suggested||value(r.role)!=NativeAppRoutingPolicy.INHERIT):r.selected.isChecked())selected.add(r);
        if(!allApps.isChecked()&&selected.isEmpty())throw new NativePeerProfiles.Rejected("SELECT_APPS_OR_ENABLE_ALL_APP_CAPTURE");
        if(selected.size()>512)throw new NativePeerProfiles.Rejected("TOO_MANY_EXPLICIT_APP_RULES");
        String[] names=new String[selected.size()];int[] appCat=new int[names.length],appRole=new int[names.length];
        for(int i=0;i<names.length;i++){AppRow r=selected.get(i);names[i]=r.pkg;appCat[i]=r.category.getSelectedItemPosition();appRole[i]=value(r.role);}
        if(!allApps.isChecked()){
            Set<String> included=new HashSet<>(Arrays.asList(names));
            for(int i=0;i<names.length;i++){
                int uid=getPackageManager().getApplicationInfo(names[i],0).uid;
                String[] shared=getPackageManager().getPackagesForUid(uid);
                if(uid<10000||shared==null||shared.length==0)throw new NativePeerProfiles.Rejected("SELECTED_UID_UNSUPPORTED_USE_ALL_APP_MODE");
                for(String member:shared){int j=Arrays.asList(names).indexOf(member);if(!included.contains(member)||j<0||appCat[j]!=appCat[i]||appRole[j]!=appRole[i])throw new NativePeerProfiles.Rejected("SHARED_UID_REQUIRES_ALL_MEMBERS_SAME_RULE_OR_ALL_APP_MODE");}
            }
        }
        Intent config=new Intent(this,NativeAppRoutingService.class).setAction(NativeAppRoutingService.START)
            .putExtra("singleExit",single).putExtra("home",useHome).putExtra("homeCidr",cidr).putExtra("homeDnsHosts",homeDns).putExtra("default",def).putExtra("categories",cat).putExtra("protocols",proto)
            .putExtra("autoRecovery",autoRecovery.isChecked()).putExtra("networkPreference",networkPreference.getSelectedItemPosition()).putExtra("rootEgressGuard",rootGuardSelected()).putExtra("rootLocalDiscovery",discoverySelected()).putExtra("validationCompat",bridgeSelected()).putExtra("strictIpGuard",strictSelected()).putExtra("dnsStrategy",dnsStrategy.getSelectedItemPosition()).putExtra("dnsMode",dnsMode.getSelectedItemPosition()).putExtra("dnsProvider",dnsProvider.getSelectedItemPosition()).putExtra("dnsRole",dnsRole.getSelectedItemPosition()).putExtra("dnsAlternate",dnsAlternate.getSelectedItemPosition()).putExtra("hostsEnabled",hostsEnabled.isChecked()).putExtra("blockExternal853",blockExternal853.isChecked())
            .putExtra("bootstrapOption",bootstrapOption.getSelectedItemPosition()).putExtra("allApps",allApps.isChecked()).putExtra("apps",names).putExtra("appCategories",appCat).putExtra("appRoles",appRole).putExtra("overrides",ips);
        if(approvedLan!=null)config.putExtra("localLanRanges",approvedLanRanges).putExtra("localLanNetwork",approvedLan.network.getNetworkHandle())
            .putExtra("localLanConnected",approvedLan.ranges).putExtra("localLanAddress",approvedLan.local).putExtra("localLanInterface",approvedLan.iface).putExtra("localLanTrusted",trustedLan);
        NativePeerProfiles.validateOffline(this,config);
        return config;
    }
    private static String preflightReason(Exception e){
        if(e instanceof NativePeerProfiles.Rejected){
            String code=((NativePeerProfiles.Rejected)e).code;
            switch(code){
                case "VALIDATION_REQUIRES_ROOT_GUARD_AND_STRICT_DNS":return "Wi-Fi recovery mode requires Strict DNS under Protection.";
                case "EGRESS_REQUIRES_ALL_APP_CAPTURE":return "Root protection requires all-app capture under Routing.";
                case "EGRESS_JOURNAL_PENDING_RECOVER_OFFLINE":return "Inspect or recover the retained guard under Protection before starting.";
                case "STRICT_IP_REQUIRES_GUARD_NO_BRIDGE_NO_DISCOVERY":return "Strict IP cannot be combined with Wi-Fi recovery or local discovery.";
                case "SINGLE_REQUIRES_STANDARD_EXIT_A":return "Single tunnel requires Standard protection, Home off, and Exit A for default Internet and DNS. Saved Exit B rules remain blocked until enabled again.";
                case "INVALID_PROTECTION_MODE":return "Choose a protection mode.";
                case "LAN_MANUAL_STANDARD_ONLY":return "Local LAN requires manual Standard all-app mode. Turn off LAN approval before persistent or Enhanced setup.";
                case "LAN_LINK_CHANGED":return "Approved Wi-Fi changed or is unavailable. Review Local network access in Routing.";
                case "LAN_SCOPE_REFUSED":return "LAN ranges must be connected private IPv4 networks and must not overlap Home.";
                case "CHOOSE_ONE_TOPOLOGY":return "Choose one connection type under Tunnels. Single Exit A cannot include Home in this preview.";
                case "SINGLE_REQUIRES_STANDARD":return "Exit A only requires Standard Mode in this preview. Choose Standard or enable both Internet exits.";
                case "exit-a/PROFILE_MISSING":return "Import an Exit A WireGuard profile in Tunnels.";
                case "exit-b/PROFILE_MISSING":return "This connection requires Exit B. Import its profile or explicitly choose Exit A only.";
                case "home/PROFILE_MISSING":return "This connection includes Home. Import a Home profile or choose a connection type without Home.";
                case "home/HOME_DNS_NOT_AUTHORIZED":case "HOME_DNS_NOT_AUTHORIZED":return "Review Home DNS under Configure your home network. Only imported private DNS servers inside confirmed networks may be selected.";
                case "HOME_CONFIRMATION_REQUIRED":return "Open Tunnels → Configure your home network and confirm the private network ranges. Importing a profile alone does not configure Home.";
                case "ENCRYPTED_STORE_UNAVAILABLE":return "The encrypted profile store could not be read. Do not clear app data; review local diagnostics.";
                case "PRIVATE_DNS_NOT_OFF":return "Turn off Android Private DNS in system network settings for this preview. Wonhee provides its own encrypted DNS.";
                case "SELECT_APPS_OR_ENABLE_ALL_APP_CAPTURE":return "Choose all-app capture or select apps in Routing.";
                case "SHARED_UID_REQUIRES_ALL_MEMBERS_SAME_RULE_OR_ALL_APP_MODE":return "Apps sharing an Android UID need matching rules. Review Routing or choose all-app capture.";
                case "home/HOME_CIDR_NOT_COVERED":return "Home networks missing or not covered by the imported profile. Open Tunnels → Configure your home network, confirm the private ranges, then Save & return home. The imported profile is unchanged.";
                default:return code;
            }
        }
        return e instanceof IllegalArgumentException?"Check Home CIDR, routing and DNS selections.":e.getClass().getSimpleName();
    }
    private void launch(){if(rootRecoveryBusy||disconnectInProgress)return;try{restoreTrustedLanForManualConnect();Intent config=makeIntent();if(!lanRestoreReason.isEmpty())config.putExtra("localLanRestoreReason",lanRestoreReason);if(manualLanDraftEligible()&&NativeTrustedLan.saved(this)&&(approvedLan==null||trustedLan))config.putExtra("localLanAutoRestore",true);if(!NativeRecoveryMonitor.resumeAfterExplicitConnect(this))throw new IllegalStateException("Recovery resume not saved");startForegroundService(config);if(!rememberLan)clearLanApproval();notice.setText("Starting…");}catch(Exception e){showSetupFailure(e);}}
    private void renameProfile(int slot){
        if(slot<0||slot>=3||!profileInventoryReady||!profilePresent[slot]||NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy||disconnectInProgress)return;
        final String identity=profileIdentities[slot];
        if(identity==null)return;
        EditText name=new EditText(this);name.setSingleLine(true);name.setSaveEnabled(false);
        name.setHint("Example: Netherlands");name.setText(profileLabels[slot]);
        name.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(NativeTunnelLabels.MAX)});
        android.app.AlertDialog dialog=new android.app.AlertDialog.Builder(this).setTitle("Name "+NativePeerProfiles.SLOTS[slot])
            .setMessage("Optional local display name. Do not enter keys or endpoints. This does not change the WireGuard profile, routing, or backup. Leave empty to remove the name.")
            .setView(name).setPositiveButton("Save",null).setNegativeButton("Cancel",null).create();
        dialog.setOnShowListener(d->dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                if(NativeAppRoutingService.running()||rootRecoveryBusy||archiveBusy||disconnectInProgress)throw new IllegalStateException();
                SecureTunnelProfileStore.Profile current=NativePeerProfiles.load(this)[slot];
                if(current==null||!identity.equals(NativeTunnelLabels.identity(current.configuration)))throw new IllegalStateException();
                String value=NativeTunnelLabels.normalize(name.getText().toString());
                android.content.SharedPreferences.Editor e=draft.edit();
                if(value.isEmpty())e.remove("displayIdentity:"+slot).remove("displayLabel:"+slot);
                else e.putString("displayIdentity:"+slot,identity).putString("displayLabel:"+slot,value);
                if(!e.commit())throw new IllegalStateException();
                profileLabels[slot]=value;updateLive();dialog.dismiss();
            }catch(IllegalArgumentException e){name.setError("Use a short printable name, without control or formatting characters.");}
            catch(Exception e){name.setError("Profile changed or maintenance is active. Close and review the saved profile.");}
        }));
        dialog.show();if(dialog.getWindow()!=null)dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
    }
    private void refresh(){
        try{
            SecureTunnelProfileStore.Profile[] p=NativePeerProfiles.load(this);StringBuilder s=new StringBuilder();
            for(int i=0;i<3;i++){
                profilePresent[i]=p[i]!=null;
                profileIdentities[i]=p[i]==null?null:NativeTunnelLabels.identity(p[i].configuration);
                profileLabels[i]=NativeTunnelLabels.boundLabel(profileIdentities[i],draft.getString("displayIdentity:"+i,""),draft.getString("displayLabel:"+i,""));
            }
            profileInventoryReady=true;
            for(int i=0;i<3;i++){String receipt=p[i]==null?"Not configured":"Encrypted profile saved";s.append(NativePeerProfiles.SLOTS[i]).append(": ").append(receipt).append('\n');profileReceipts[i].setText(receipt);}
            profiles.setText(s.toString());
        }catch(Exception e){profileInventoryReady=false;Arrays.fill(profilePresent,false);Arrays.fill(profileIdentities,null);Arrays.fill(profileLabels,null);profiles.setText("Encrypted profile store unavailable");for(TextView receipt:profileReceipts)receipt.setText("Profile status unavailable");}
        final long generation=++hostsGeneration;
        new Thread(()->{
            String result;try{RootBlocklistStore.Snapshot snapshot=RootBlocklistStore.current(getFilesDir());result=snapshot==null?"No imported hosts list":snapshot.summary();}
            catch(Exception e){result="Hosts snapshot unavailable";}
            final String text=result;runOnUiThread(()->{if(generation==hostsGeneration&&!isDestroyed())hostsStatus.setText(text);});
        },"WonheeHostsSummary").start();
        updateLive();
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);if(result!=RESULT_OK){if(request==VPN)notice.setText("VPN permission was not granted. Connect again to review the Android permission prompt.");return;}
        if(request==VPN){launch();return;}
        if(request==EXPORT_DIAGNOSTICS&&data!=null&&data.getData()!=null){
            try(java.io.OutputStream out=getContentResolver().openOutputStream(data.getData(),"wt")){
                if(out==null)throw new java.io.IOException("No output");
                out.write(healthReport().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                notice.setText("Health report exported. Review before sharing.");showPage(0);
            }catch(Exception e){notice.setText("Health report export refused.");showPage(0);}return;
        }
        if(request==EXPORT_HOSTS&&data!=null&&data.getData()!=null){exportHosts(data.getData());return;}
        if((request==EXPORT_PROFILES||request==IMPORT_PROFILES)&&data!=null&&data.getData()!=null){profilePassword(data.getData(),request==EXPORT_PROFILES);return;}
        if((request==EXPORT_SETTINGS||request==IMPORT_SETTINGS)&&data!=null&&data.getData()!=null){
            try{if(request==EXPORT_SETTINGS){exportSettings(data.getData());notice.setText("Settings backup exported. Keep it private.");showPage(0);}else importSettings(data.getData());}
            catch(Exception e){notice.setText("Settings operation refused. Existing profiles retained; check backup and stopped protection state.");showPage(0);}return;
        }
        if((request==EXPORT_RULES||request==IMPORT_RULES)&&data!=null&&data.getData()!=null){
            try{if(request==EXPORT_RULES){exportRouting(data.getData());notice.setText("Routing backup exported (no tunnel keys or DNS settings).");showPage(0);}else importRouting(data.getData());}
            catch(Exception e){notice.setText("Routing backup operation refused.");showPage(0);}return;
        }
        if(request==HOSTS&&data!=null&&data.getData()!=null){
            android.net.Uri uri=data.getData();hostsStatus.setText("Importing local list…");
            new Thread(()->{
                try(InputStream in=getContentResolver().openInputStream(uri)){RootBlocklistStore.importFrom(getFilesDir(),in);runOnUiThread(()->{hostsEnabled.setChecked(true);refresh();});}
                catch(Exception e){runOnUiThread(()->hostsStatus.setText("Import refused; prior valid list retained"));}
            },"WonheeHostsImport").start();return;
        }
        if(request>=IMPORT&&request<IMPORT+3&&data!=null&&data.getData()!=null){
            // Document picker may recreate the Activity. Always restore the import destination.
            showPage(1);
            try(InputStream in=getContentResolver().openInputStream(data.getData())){
                NativePeerProfiles.save(this,request-IMPORT,in);
                if(request==IMPORT+2){
                    // Imported credentials are saved, not activated; leave
                    // chosen topology intact and require Home confirmation.
                    if(!draft.edit().putBoolean(HOME_RECONFIRM,true).remove(CONFIRMED_HOME).remove(HOME_DNS).commit())throw new java.io.IOException("Home confirmation state not saved");
                    refresh();notice.setText("Home profile saved. Confirm destinations to finish setup.");tunnelImportStatus.setText("Home profile saved. Confirm destinations to finish setup.");pickHomeRoute();
                }else{
                    refresh();String receipt=NativePeerProfiles.SLOTS[request-IMPORT]+" profile saved. Connection type unchanged.";notice.setText(receipt);tunnelImportStatus.setText(receipt);
                }
            }catch(NativePeerProfiles.Rejected e){android.util.Log.i("WonheeAppRouting","IMPORT REFUSED — "+(e.code.matches("[A-Za-z0-9_/-]{1,160}")?e.code:"PROFILE_VALIDATION_REFUSED"));notice.setText("Import refused: "+e.code);tunnelImportStatus.setText("Import refused: "+e.code);}
            catch(Exception|LinkageError e){notice.setText("Import refused");tunnelImportStatus.setText("Import refused. Review the selected profile.");}
        }
    }
}
