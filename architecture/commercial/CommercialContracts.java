package studio.yooshastan.wonhee.commercial;
import java.util.Objects;
import java.util.Set;

/** Offline architecture prototype. Deliberately not an Android source set. */
public final class CommercialContracts {
    private CommercialContracts() {}
    // This catalog documents the non-commercial baseline. The VPN core must
    // never call an entitlement provider to decide any of these operations.
    public enum CoreFeature { BYO_PROFILE, MULTI_EXIT, APP_PROTOCOL_ROUTING, ENCRYPTED_DNS,
        BASELINE_FILTERING, PROFILE_IMPORT_EXPORT, RECOVERY, LEAK_PREVENTION, KILL_SWITCH }
    public enum OptionalTool { BATCH_PROFILE_ORGANIZATION, USER_SCHEDULES, PROFESSIONAL_LOCAL_REPORTS }
    public enum Mode { STANDARD, ENHANCED }
    public enum Plan { FREE, PRO, CONNECT, STUDIO_PASS }
    public interface Entitlements { Set<OptionalTool> verifiedLocalTools(); }
    public static final Entitlements NO_ENTITLEMENTS = Set::of;
    public enum Study { WIREGUARD_HANDSHAKE, SYNTHETIC_DNS, SYNTHETIC_TRANSITION, SYNTHETIC_FILTER }
    public enum Protocol { WIREGUARD, DOH, DOT, DOQ, FIXTURE }
    public enum Outcome { SUCCESS, TIMEOUT, AUTH_FAILURE, UNSUPPORTED, OTHER }
    public enum LatencyBucket { NOT_MEASURED, UNDER_25_MS, MS_25_TO_99, MS_100_TO_499, MS_500_OR_MORE }
    // Closed vocabulary only. Not a wire format; no timestamps, device IDs,
    // arbitrary strings, endpoint, query name, app or network metadata.
    public record SyntheticAggregate(Study study, Protocol protocol, Outcome outcome,
        LatencyBucket latency, int count) {
        public SyntheticAggregate {
            Objects.requireNonNull(study); Objects.requireNonNull(protocol);
            Objects.requireNonNull(outcome); Objects.requireNonNull(latency);
            if (count < 1 || count > 16) throw new IllegalArgumentException("bounded fixture count");
            boolean valid = switch(study) {
                case WIREGUARD_HANDSHAKE, SYNTHETIC_TRANSITION -> protocol == Protocol.WIREGUARD;
                case SYNTHETIC_DNS -> protocol == Protocol.DOH || protocol == Protocol.DOT || protocol == Protocol.DOQ;
                case SYNTHETIC_FILTER -> protocol == Protocol.FIXTURE;
            };
            if (!valid) throw new IllegalArgumentException("study/protocol mismatch");
            if (outcome != Outcome.SUCCESS && latency != LatencyBucket.NOT_MEASURED)
                throw new IllegalArgumentException("failure latency not measured");
        }
    }
    // A future consent controller may store study-specific consent. This
    // prototype does not store it and cannot grant authorization or transmit.
    public enum Consent { NOT_ASKED, DECLINED, OPTED_IN, REVOKED, EXPIRED }
    public interface ResearchAvailability { boolean localStudyAvailable(Study study); boolean submissionAvailable(Study study); }
    public static final ResearchAvailability INACTIVE_RESEARCH = new ResearchAvailability() {
        public boolean localStudyAvailable(Study study) { return false; }
        public boolean submissionAvailable(Study study) { return false; }
    };
    // No provisioner implementation, credentials, destination or transport.
    public interface ManagedServiceAvailability { boolean provisioningAvailable(); }
    public static final ManagedServiceAvailability NO_MANAGED_SERVICE = () -> false;
}
