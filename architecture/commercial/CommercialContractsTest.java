package studio.yooshastan.wonhee.commercial;
import static studio.yooshastan.wonhee.commercial.CommercialContracts.*;
public final class CommercialContractsTest {
    static void check(boolean ok){if(!ok)throw new AssertionError();}
    static void rejects(Runnable r){try{r.run();throw new AssertionError("expected rejection");}catch(IllegalArgumentException|NullPointerException expected){}}
    public static void main(String[] args){
        check(NO_ENTITLEMENTS.verifiedLocalTools().isEmpty());
        check(!NO_MANAGED_SERVICE.provisioningAvailable());
        for(Study s:Study.values()){
            check(!INACTIVE_RESEARCH.localStudyAvailable(s));
            check(!INACTIVE_RESEARCH.submissionAvailable(s));
        }
        for(Study s:Study.values())for(Protocol p:Protocol.values()){
            boolean allowed=switch(s){case WIREGUARD_HANDSHAKE,SYNTHETIC_TRANSITION->p==Protocol.WIREGUARD;
                case SYNTHETIC_DNS->p==Protocol.DOH||p==Protocol.DOT||p==Protocol.DOQ;
                case SYNTHETIC_FILTER->p==Protocol.FIXTURE;};
            Runnable sample=()->new SyntheticAggregate(s,p,Outcome.SUCCESS,LatencyBucket.UNDER_25_MS,1);
            if(allowed)sample.run();else rejects(sample);
        }
        for(int n:new int[]{-1,0,17,Integer.MAX_VALUE})rejects(()->new SyntheticAggregate(Study.SYNTHETIC_DNS,Protocol.DOH,Outcome.SUCCESS,LatencyBucket.UNDER_25_MS,n));
        rejects(()->new SyntheticAggregate(null,Protocol.DOH,Outcome.SUCCESS,LatencyBucket.UNDER_25_MS,1));
        rejects(()->new SyntheticAggregate(Study.SYNTHETIC_DNS,Protocol.DOH,Outcome.TIMEOUT,LatencyBucket.UNDER_25_MS,1));
        check(new SyntheticAggregate(Study.SYNTHETIC_DNS,Protocol.DOQ,Outcome.TIMEOUT,LatencyBucket.NOT_MEASURED,16).count()==16);
        System.out.println("Offline commercial contracts PASS (not runtime or anonymity proof)");
    }
}
