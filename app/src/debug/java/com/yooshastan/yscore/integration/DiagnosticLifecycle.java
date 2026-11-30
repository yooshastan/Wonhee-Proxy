package com.yooshastan.yscore.integration;
import java.util.Arrays;

/** Transport-independent, in-memory consent and lifecycle gate.
 * A verified adapter must supply service/session identifiers, never UI or wire claims.
 * No IPC, privilege, persistence, or background work. No automatic re-enrollment.
 * Explicit revoke, service death, transport failure and disconnect clear all evidence.
 */
public final class DiagnosticLifecycle {
    private boolean consent;
    private byte[] epoch,session;
    private long generation,revision,lastClock;
    private int mask;
    private RoleEvidence evidence;
    private boolean exhausted,pending;
    private static boolean id(byte[] b){return b!=null&&b.length==16&&!Arrays.equals(b,new byte[16]);}
    private void clear(){
        epoch=null;session=null;generation=0;mask=0;evidence=null;pending=false;
        if(revision==Long.MAX_VALUE){exhausted=true;consent=false;}else revision++;
    }
    public synchronized void optIn(){if(!exhausted){clear();if(!exhausted)consent=true;}}
    public synchronized void revoke(){consent=false;clear();}
    public synchronized void disconnect(){revoke();}
    public synchronized void serviceLost(){revoke();}
    public synchronized boolean begin(byte[] ep,byte[] sid,boolean verifiedTransport,boolean authenticated,boolean capabilityGranted){
        clear();
        if(exhausted||!consent||!verifiedTransport||!authenticated||!capabilityGranted||!id(ep)||!id(sid)){
            consent=false;return false;
        }
        epoch=ep.clone();session=sid.clone();return true;
    }
    public synchronized boolean generationChanged(long next,int requested){
        evidence=null;pending=false;
        if(!consent||session==null||requested<1||requested>63||next==0||Long.compareUnsigned(next,generation)<=0){
            revoke();return false;
        }
        if(revision==Long.MAX_VALUE){exhausted=true;revoke();return false;}
        revision++;generation=next;mask=requested;return true;
    }
    /** Capture only after routing locks have been released. This ticket is local, not a grant. */
    public synchronized long requestRevision(){
        if(!consent||session==null||generation==0||pending)return -1;
        if(revision==Long.MAX_VALUE){exhausted=true;revoke();return -1;}
        pending=true;return ++revision;
    }
    private boolean clock(long now){
        if(now<0||now<lastClock){revoke();return false;}
        lastClock=now;return true;
    }
    public synchronized boolean accept(long request,RoleEvidence candidate,long elapsedMs,boolean sameClock,boolean channelAuthenticated){
        if(!clock(elapsedMs)||!consent||session==null)return false;
        if(!channelAuthenticated){revoke();return false;}
        if(!pending||request!=revision)return false;
        pending=false;evidence=null;
        if(candidate==null||!candidate.isCurrent(epoch,session,generation,mask,elapsedMs,sameClock))return false;
        evidence=candidate;return true;
    }
    public synchronized RoleEvidence current(long elapsedMs,boolean sameClock,boolean channelAuthenticated){
        if(!clock(elapsedMs)||!consent||session==null)return null;
        if(!channelAuthenticated){revoke();return null;}
        if(evidence!=null&&!evidence.isCurrent(epoch,session,generation,mask,elapsedMs,sameClock))evidence=null;
        return evidence;
    }
}
