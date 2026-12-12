/*
 * pqake-sim.cc — ns-3 evaluation of the ML-KEM + Falcon + Ascon UAV<->GCS AKE.
 *
 * Every handshake message is produced and verified by the real protocol implementation
 * (libpqake: liboqs ML-KEM/Falcon, ascon-c Ascon-AEAD128/XOF128). Message sizes on the air
 * are therefore exact. The CPU time charged for each protocol step comes from a per-platform
 * cost table (measured host profiles, or Cortex-M4 cycle counts from pqm4), applied to the
 * operations the library actually executed in that step. The GCS is a single-CPU FIFO server.
 *
 * Topologies:
 *   wifi       : 802.11n 2.4 GHz ad-hoc, LogDistance + Nakagami fading, MinstrelHt, N UAVs
 *   multihop   : chain GCS - relay UAVs - UAV, AODV or OLSR
 *   narrowband : point-to-point telemetry radio (e.g. 57.6 kb/s SiK-class) with packet error rate
 *
 * Output: one CSV row per UAV per run (appended to --out).
 */
#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/olsr-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/propagation-module.h"
#include "ns3/wifi-module.h"

extern "C" {
#include "pqake.h"
}

#include <fstream>
#include <map>
#include <random>
#include <sstream>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("PqakeSim");

/* ------------------------------------------------------------ cost model */
struct CostTable {
    double fixed_us[OP__COUNT] = {0};
    double per_byte_us[OP__COUNT] = {0};
};

static int OpIndex(const std::string& n) {
    for (int i = 0; i < OP__COUNT; i++)
        if (n == pqake_op_name(i)) return i;
    return -1;
}

/* costs.csv: profile,suite,op,fixed_us,per_byte_us */
static CostTable LoadCosts(const std::string& file, const std::string& profile, const std::string& suite) {
    CostTable c;
    std::ifstream f(file);
    NS_ABORT_MSG_IF(!f, "cannot open cost table " << file);
    std::string line;
    bool found = false;
    std::getline(f, line);
    while (std::getline(f, line)) {
        std::stringstream ss(line);
        std::string p, s, op, a, b;
        std::getline(ss, p, ',');
        std::getline(ss, s, ',');
        std::getline(ss, op, ',');
        std::getline(ss, a, ',');
        std::getline(ss, b, ',');
        if (p != profile || s != suite) continue;
        int i = OpIndex(op);
        if (i < 0) continue;
        c.fixed_us[i] = std::stod(a);
        c.per_byte_us[i] = std::stod(b);
        found = true;
    }
    NS_ABORT_MSG_IF(!found, "no costs for profile=" << profile << " suite=" << suite);
    return c;
}

static Time StepCost(const pqake_oplog& before, const pqake_oplog& after, const CostTable& c) {
    double us = 0;
    for (int i = 0; i < OP__COUNT; i++) {
        double n = after.count[i] - before.count[i];
        double b = (double)(after.bytes[i] - before.bytes[i]);
        us += n * c.fixed_us[i] + b * c.per_byte_us[i];
    }
    return MicroSeconds((int64_t)(us + 0.5));
}

/* ------------------------------------------------------------ globals */
static const uint64_t EPOCH_US = 1767225600ull * 1000000ull; /* 2026-01-01 */
static uint64_t SimClock(void*) { return EPOCH_US + (uint64_t)Simulator::Now().GetMicroSeconds(); }

static std::mt19937_64 g_rng;
static void SimRng(void*, uint8_t* b, size_t n) {
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)g_rng();
}

static const uint16_t GCS_PORT = 9000;
static const uint8_t ACK = 0xA5;

struct UavResult {
    double start = -1, uavEst = -1, gcsConfirm = -1;
    double uavCpuMs = 0, gcsCpuMs = 0, gcsQueueMs = 0;
    uint32_t triesM1 = 0, triesM3 = 0;
    uint32_t bytesUav = 0, bytesGcs = 0; /* application payload bytes incl. retransmissions */
    uint32_t m1 = 0, m2 = 0, m3 = 0;
    int err = 0;
    uint32_t tlmSent = 0, tlmRecv = 0;
    double tlmDelaySum = 0;
    double coord = 0; /* distance / hops / speed for reporting */
};
static std::vector<UavResult> g_res;

/* ------------------------------------------------------------ GCS app */
class GcsApp : public Application {
  public:
    void Setup(pqake_party* p, const CostTable& cost) { m_party = p; m_cost = cost; }

  private:
    struct Slot {
        pqake_session* s = nullptr;
        uint8_t m1h[32];
        std::vector<uint8_t> m2;
        Address from;
        int uavIndex = -1;
    };
    void StartApplication() override {
        m_sock = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_sock->Bind(InetSocketAddress(Ipv4Address::GetAny(), GCS_PORT));
        m_sock->SetRecvCallback(MakeCallback(&GcsApp::Recv, this));
    }
    void StopApplication() override {
        if (m_sock) m_sock->Close();
    }
    /* single-CPU FIFO: returns time at which a job of cost c submitted now completes */
    Time Reserve(Time c, double* queueMs) {
        Time start = std::max(Simulator::Now(), m_busyUntil);
        if (queueMs) *queueMs += (start - Simulator::Now()).GetSeconds() * 1e3;
        m_busyUntil = start + c;
        return m_busyUntil - Simulator::Now();
    }
    void SendLater(Time d, std::vector<uint8_t> buf, Address to) {
        Simulator::Schedule(d, [this, buf, to]() {
            Ptr<Packet> p = Create<Packet>(buf.data(), buf.size());
            m_sock->SendTo(p, 0, to);
        });
    }
    static int UavIndexFromId(const uint8_t* id) { return atoi(std::string((const char*)id + 4, 4).c_str()); }

    void Recv(Ptr<Socket> sock) {
        Address from;
        Ptr<Packet> p;
        while ((p = sock->RecvFrom(from))) {
            std::vector<uint8_t> in(p->GetSize());
            p->CopyData(in.data(), in.size());
            if (in.size() < 2) continue;
            uint8_t type = in[0];
            if (type == PQAKE_MSG_DATA) {
                auto it = m_byAddr.find(InetSocketAddress::ConvertFrom(from).GetIpv4().Get());
                if (it == m_byAddr.end()) continue;
                Slot& sl = m_slots[it->second];
                uint8_t pt[256];
                size_t pl = 0;
                pqake_oplog b = sl.s->log;
                if (pqake_open(sl.s, in.data(), in.size(), pt, &pl) == PQAKE_OK && pl >= 8) {
                    Time c = StepCost(b, sl.s->log, m_cost);
                    double sentAt;
                    memcpy(&sentAt, pt, 8);
                    UavResult& r = g_res[sl.uavIndex];
                    r.tlmRecv++;
                    r.tlmDelaySum += (Simulator::Now() + Reserve(c, nullptr)).GetSeconds() - sentAt;
                }
                continue;
            }
            if ((type != PQAKE_MSG_M1 && type != PQAKE_MSG_M3) || in.size() < 11) continue;
            const uint8_t* id = type == PQAKE_MSG_M1 ? &in[3] : &in[2];
            std::string key((const char*)id, 8);
            Slot& sl = m_slots[key];
            if (!sl.s) {
                sl.s = (pqake_session*)calloc(1, sizeof(pqake_session));
                sl.uavIndex = UavIndexFromId(id);
            }
            UavResult& r = g_res[sl.uavIndex];
            if (type == PQAKE_MSG_M1) {
                uint8_t h[32];
                m_party->suite->sym->hash32(h, in.data(), in.size());
                if (!sl.m2.empty() && !memcmp(h, sl.m1h, 32)) { /* retransmitted M1 -> cached M2 */
                    r.bytesGcs += sl.m2.size();
                    SendLater(Reserve(MicroSeconds(5), nullptr), sl.m2, from);
                    continue;
                }
                pqake_session_init(sl.s, m_party, 0);
                std::vector<uint8_t> out(PQAKE_MAX_MSG);
                size_t ol = out.size();
                int e = pqake_gcs_process_m1(sl.s, in.data(), in.size(), out.data(), &ol);
                Time c = StepCost(pqake_oplog{}, sl.s->log, m_cost);
                r.gcsCpuMs += c.GetSeconds() * 1e3;
                Time d = Reserve(c, &r.gcsQueueMs);
                if (e) { r.err = e; continue; }
                out.resize(ol);
                memcpy(sl.m1h, h, 32);
                sl.m2 = out;
                r.m2 = ol;
                r.bytesGcs += ol;
                SendLater(d, out, from);
            } else {
                if (sl.s->state == ST_ESTABLISHED) { /* duplicate M3 */
                    r.bytesGcs += 1;
                    SendLater(Reserve(MicroSeconds(5), nullptr), {ACK}, from);
                    continue;
                }
                pqake_oplog b = sl.s->log;
                int e = pqake_gcs_process_m3(sl.s, in.data(), in.size());
                Time c = StepCost(b, sl.s->log, m_cost);
                r.gcsCpuMs += c.GetSeconds() * 1e3;
                Time d = Reserve(c, &r.gcsQueueMs);
                if (e) { r.err = e; continue; }
                r.gcsConfirm = (Simulator::Now() + d).GetSeconds();
                m_byAddr[InetSocketAddress::ConvertFrom(from).GetIpv4().Get()] = key;
                sl.m2.clear();
                r.bytesGcs += 1;
                SendLater(d, {ACK}, from);
            }
        }
    }
    pqake_party* m_party = nullptr;
    CostTable m_cost;
    Ptr<Socket> m_sock;
    Time m_busyUntil;
    std::map<std::string, Slot> m_slots;
    std::map<uint32_t, std::string> m_byAddr;
};

/* ------------------------------------------------------------ UAV app */
class UavApp : public Application {
  public:
    void Setup(pqake_party* p, const CostTable& cost, Address gcs, const uint8_t gcsId[8], int index,
               uint8_t flags, Time rto, uint32_t maxTries, Time tlmPeriod, Time tlmDuration, uint32_t tlmBytes) {
        m_party = p; m_cost = cost; m_gcs = gcs; memcpy(m_gcsId, gcsId, 8); m_index = index;
        m_flags = flags; m_rto0 = rto; m_maxTries = maxTries; m_tlmPeriod = tlmPeriod;
        m_tlmDuration = tlmDuration; m_tlmBytes = tlmBytes;
    }

  private:
    enum { WAIT_M2, WAIT_ACK, DONE, FAILED } m_st = WAIT_M2;
    void StartApplication() override {
        m_sock = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_sock->Bind();
        m_sock->SetRecvCallback(MakeCallback(&UavApp::Recv, this));
        m_s = (pqake_session*)calloc(1, sizeof(pqake_session));
        pqake_session_init(m_s, m_party, m_flags);
        UavResult& r = g_res[m_index];
        r.start = Simulator::Now().GetSeconds();
        std::vector<uint8_t> out(PQAKE_MAX_MSG);
        size_t ol = out.size();
        int e = pqake_uav_build_m1(m_s, m_gcsId, out.data(), &ol);
        Time c = StepCost(pqake_oplog{}, m_s->log, m_cost);
        r.uavCpuMs += c.GetSeconds() * 1e3;
        if (e) { r.err = e; m_st = FAILED; return; }
        out.resize(ol);
        m_cur = out;
        r.m1 = ol;
        m_tries = 0;
        m_rto = m_rto0;
        Simulator::Schedule(c, &UavApp::Transmit, this);
    }
    void StopApplication() override {
        m_timer.Cancel();
        m_tlm.Cancel();
        if (m_sock) m_sock->Close();
    }
    void Transmit() {
        UavResult& r = g_res[m_index];
        if (m_st == DONE || m_st == FAILED) return;
        if (m_tries >= m_maxTries) { m_st = FAILED; if (!r.err) r.err = -100; return; }
        m_tries++;
        (m_st == WAIT_M2 ? r.triesM1 : r.triesM3) = m_tries;
        r.bytesUav += m_cur.size();
        m_sock->SendTo(Create<Packet>(m_cur.data(), m_cur.size()), 0, m_gcs);
        m_timer = Simulator::Schedule(m_rto, &UavApp::Transmit, this);
        m_rto = m_rto * 2;
    }
    void Recv(Ptr<Socket> sock) {
        Ptr<Packet> p;
        while ((p = sock->Recv())) {
            std::vector<uint8_t> in(p->GetSize());
            p->CopyData(in.data(), in.size());
            UavResult& r = g_res[m_index];
            if (m_st == WAIT_M2 && in.size() > 2 && in[0] == PQAKE_MSG_M2) {
                m_timer.Cancel();
                std::vector<uint8_t> out(512);
                size_t ol = out.size();
                pqake_oplog b = m_s->log;
                int e = pqake_uav_process_m2(m_s, in.data(), in.size(), out.data(), &ol);
                Time c = StepCost(b, m_s->log, m_cost);
                r.uavCpuMs += c.GetSeconds() * 1e3;
                if (e) { r.err = e; m_st = FAILED; return; }
                out.resize(ol);
                m_cur = out;
                r.m3 = ol;
                r.uavEst = (Simulator::Now() + c).GetSeconds();
                m_st = WAIT_ACK;
                m_tries = 0;
                m_rto = m_rto0;
                Simulator::Schedule(c, &UavApp::Transmit, this);
            } else if (m_st == WAIT_ACK && in.size() == 1 && in[0] == ACK) {
                m_timer.Cancel();
                m_st = DONE;
                m_tlmEnd = Simulator::Now() + m_tlmDuration;
                if (m_tlmDuration.IsStrictlyPositive()) SendTelemetry();
            }
        }
    }
    void SendTelemetry() {
        if (Simulator::Now() >= m_tlmEnd) return;
        std::vector<uint8_t> pt(std::max<uint32_t>(m_tlmBytes, 8), 0x42), rec(pt.size() + 64);
        size_t rl = rec.size();
        pqake_oplog b = m_s->log;
        pqake_seal(m_s, pt.data(), pt.size(), rec.data(), &rl); /* encrypt to learn cost */
        Time c = StepCost(b, m_s->log, m_cost);
        /* re-seal with the actual send timestamp embedded (send time = now + c) */
        double sendAt = (Simulator::Now()).GetSeconds();
        memcpy(pt.data(), &sendAt, 8);
        m_s->tx_seq--;
        rl = rec.size();
        pqake_seal(m_s, pt.data(), pt.size(), rec.data(), &rl);
        rec.resize(rl);
        Simulator::Schedule(c, [this, rec]() {
            g_res[m_index].tlmSent++;
            m_sock->SendTo(Create<Packet>(rec.data(), rec.size()), 0, m_gcs);
        });
        m_tlm = Simulator::Schedule(m_tlmPeriod, &UavApp::SendTelemetry, this);
    }

    pqake_party* m_party = nullptr;
    pqake_session* m_s = nullptr;
    CostTable m_cost;
    Address m_gcs;
    uint8_t m_gcsId[8];
    int m_index = 0;
    uint8_t m_flags = 0;
    Ptr<Socket> m_sock;
    std::vector<uint8_t> m_cur;
    uint32_t m_tries = 0, m_maxTries = 6;
    Time m_rto0, m_rto;
    EventId m_timer, m_tlm;
    Time m_tlmPeriod, m_tlmDuration, m_tlmEnd;
    uint32_t m_tlmBytes = 36;
};

/* ------------------------------------------------------------ main */
int main(int argc, char* argv[]) {
    std::string suiteName = "P-512", mode = "full", topo = "wifi", routing = "aodv";
    std::string costFile = "costs.csv", uavProfile = "host-avx2", gcsProfile = "host-avx2";
    std::string out = "results.csv", rate = "57600bps", tag = "";
    uint32_t nUav = 1, hops = 1, run = 1, mtu = 1500, maxTries = 6, tlmBytes = 36;
    double distance = 100, altitude = 100, speed = 0, radius = 300, per = 0.0, spacing = 150;
    double startAt = 1.0, jitter = 0.1, rtoS = 1.0, simTime = 120, tlmDur = 0, tlmHz = 10;
    double ple = 2.2, nakagamiM = 2.0, txPower = 20, skewS = 10, p2pDelayMs = 5;

    CommandLine cmd(__FILE__);
    cmd.AddValue("suite", "P-512|P-768|P-1024|P-512-AES|D-44|D-44-AES|C-X25519|C-P256", suiteName);
    cmd.AddValue("mode", "full|cached|ephemeral", mode);
    cmd.AddValue("topo", "wifi|multihop|narrowband", topo);
    cmd.AddValue("routing", "aodv|olsr (multihop)", routing);
    cmd.AddValue("costs", "cost table CSV", costFile);
    cmd.AddValue("uavProfile", "CPU profile for UAVs (host-avx2|host-portable|m4)", uavProfile);
    cmd.AddValue("gcsProfile", "CPU profile for the GCS", gcsProfile);
    cmd.AddValue("nUav", "number of UAVs", nUav);
    cmd.AddValue("hops", "hops for multihop", hops);
    cmd.AddValue("spacing", "relay spacing (m)", spacing);
    cmd.AddValue("distance", "GCS-UAV horizontal distance (m) for single UAV", distance);
    cmd.AddValue("altitude", "UAV altitude (m)", altitude);
    cmd.AddValue("speed", "UAV mean speed (m/s), Gauss-Markov 3D; 0 = static", speed);
    cmd.AddValue("radius", "deployment radius for swarms / mobility box (m)", radius);
    cmd.AddValue("per", "packet error rate (narrowband link)", per);
    cmd.AddValue("rate", "narrowband data rate", rate);
    cmd.AddValue("p2pDelayMs", "narrowband propagation+radio delay (ms)", p2pDelayMs);
    cmd.AddValue("mtu", "link MTU (narrowband)", mtu);
    cmd.AddValue("ple", "path-loss exponent", ple);
    cmd.AddValue("nakagami", "Nakagami m", nakagamiM);
    cmd.AddValue("txPower", "Tx power dBm", txPower);
    cmd.AddValue("start", "handshake start time (s)", startAt);
    cmd.AddValue("jitter", "start jitter (s)", jitter);
    cmd.AddValue("rto", "initial retransmission timeout (s)", rtoS);
    cmd.AddValue("maxTries", "max transmissions per message", maxTries);
    cmd.AddValue("skew", "freshness window (s)", skewS);
    cmd.AddValue("tlmDur", "telemetry duration after handshake (s)", tlmDur);
    cmd.AddValue("tlmHz", "telemetry rate (Hz)", tlmHz);
    cmd.AddValue("tlmBytes", "telemetry payload bytes", tlmBytes);
    cmd.AddValue("simTime", "simulation time (s)", simTime);
    cmd.AddValue("run", "RNG run number", run);
    cmd.AddValue("out", "output CSV (appended)", out);
    cmd.AddValue("tag", "scenario tag", tag);

    /* ns-3's ARP pending queue defaults to 3 packets: a datagram fragmented into >3 IP fragments
     * loses the tail on first contact. Linux queues ~101 (neigh unres_qlen); match it so the
     * results reflect the protocol, not a simulator default. Override on the command line. */
    Config::SetDefault("ns3::ArpCache::PendingQueueSize", UintegerValue(100));
    cmd.Parse(argc, argv);
    RngSeedManager::SetSeed(12345);
    RngSeedManager::SetRun(run);
    g_rng.seed(run * 7919 + 17);
    NS_ABORT_MSG_IF(pqake_init(), "pqake_init failed");
    pqake_set_rng(SimRng, nullptr);
    const pqake_suite* suite = pqake_suite_by_name(suiteName.c_str());
    NS_ABORT_MSG_IF(!suite, "unknown suite");
    uint8_t flags = mode == "cached" ? PQAKE_FLAG_CACHED_CERT : mode == "ephemeral" ? PQAKE_FLAG_EPHEMERAL : 0;
    CostTable uavCost = LoadCosts(costFile, uavProfile, suiteName);
    CostTable gcsCost = LoadCosts(costFile, gcsProfile, suiteName);

    /* ---- registration by the trusted authority (offline, t < 0) ---- */
    pqake_ta ta;
    pqake_ta_init(&ta, suite);
    static const uint8_t GCS_ID[8] = {'G', 'C', 'S', '-', '0', '0', '0', '1'};
    pqake_party* gcsParty = (pqake_party*)calloc(1, sizeof(pqake_party));
    pqake_party_register(gcsParty, &ta, 'G', GCS_ID, 86400ull * 1000000, EPOCH_US);
    std::vector<pqake_party*> uavParty(nUav);
    for (uint32_t i = 0; i < nUav; i++) {
        uint8_t id[9];
        snprintf((char*)id, 9, "UAV-%04u", i % 10000);
        uavParty[i] = (pqake_party*)calloc(1, sizeof(pqake_party));
        pqake_party_register(uavParty[i], &ta, 'U', id, 86400ull * 1000000, EPOCH_US);
        pqake_party_add_peer(uavParty[i], gcsParty);
        pqake_party_add_peer(gcsParty, uavParty[i]);
        pqake_party_set_clock(uavParty[i], SimClock, nullptr);
        uavParty[i]->skew_us = (uint64_t)(skewS * 1e6);
    }
    pqake_party_set_clock(gcsParty, SimClock, nullptr);
    gcsParty->skew_us = (uint64_t)(skewS * 1e6);
    g_res.assign(nUav, UavResult());

    /* ---- topology ---- */
    NodeContainer gcsNode, uavNodes, relays;
    gcsNode.Create(1);
    uavNodes.Create(nUav);
    if (topo == "multihop") relays.Create(hops - 1);
    NodeContainer all(gcsNode, relays, uavNodes);
    InternetStackHelper internet;
    Ipv4Address gcsAddr;

    if (topo == "narrowband") {
        NS_ABORT_MSG_IF(nUav != 1, "narrowband supports one UAV");
        internet.Install(all);
        PointToPointHelper p2p;
        p2p.SetDeviceAttribute("DataRate", StringValue(rate));
        p2p.SetDeviceAttribute("Mtu", UintegerValue(mtu));
        p2p.SetChannelAttribute("Delay", TimeValue(MilliSeconds(p2pDelayMs)));
        NetDeviceContainer d = p2p.Install(gcsNode.Get(0), uavNodes.Get(0));
        for (uint32_t i = 0; i < 2; i++) {
            Ptr<RateErrorModel> em = CreateObject<RateErrorModel>();
            em->SetAttribute("ErrorRate", DoubleValue(per));
            em->SetAttribute("ErrorUnit", StringValue("ERROR_UNIT_PACKET"));
            d.Get(i)->SetAttribute("ReceiveErrorModel", PointerValue(em));
        }
        Ipv4AddressHelper ip;
        ip.SetBase("10.1.0.0", "255.255.255.0");
        Ipv4InterfaceContainer ifs = ip.Assign(d);
        gcsAddr = ifs.GetAddress(0);
        g_res[0].coord = per;
    } else {
        WifiHelper wifi;
        wifi.SetStandard(WIFI_STANDARD_80211n);
        wifi.SetRemoteStationManager("ns3::MinstrelHtWifiManager");
        YansWifiChannelHelper chan;
        chan.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
        chan.AddPropagationLoss("ns3::LogDistancePropagationLossModel", "Exponent", DoubleValue(ple),
                                "ReferenceLoss", DoubleValue(40.05));
        if (nakagamiM > 0)
            chan.AddPropagationLoss("ns3::NakagamiPropagationLossModel", "m0", DoubleValue(nakagamiM), "m1",
                                    DoubleValue(nakagamiM), "m2", DoubleValue(nakagamiM));
        YansWifiPhyHelper phy;
        phy.SetChannel(chan.Create());
        phy.Set("ChannelSettings", StringValue("{0, 20, BAND_2_4GHZ, 0}"));
        phy.Set("TxPowerStart", DoubleValue(txPower));
        phy.Set("TxPowerEnd", DoubleValue(txPower));
        WifiMacHelper mac;
        mac.SetType("ns3::AdhocWifiMac");
        NetDeviceContainer devs = wifi.Install(phy, mac, all);

        if (topo == "multihop") {
            if (routing == "olsr") { OlsrHelper olsr; internet.SetRoutingHelper(olsr); }
            else { AodvHelper aodv; internet.SetRoutingHelper(aodv); }
        }
        internet.Install(all);
        Ipv4AddressHelper ip;
        ip.SetBase("10.0.0.0", "255.255.0.0");
        Ipv4InterfaceContainer ifs = ip.Assign(devs);
        gcsAddr = ifs.GetAddress(0);

        MobilityHelper fixedMob;
        Ptr<ListPositionAllocator> pos = CreateObject<ListPositionAllocator>();
        pos->Add(Vector(0, 0, 2)); /* GCS antenna mast */
        if (topo == "multihop")
            for (uint32_t h = 1; h < hops; h++) pos->Add(Vector(h * spacing, 0, altitude));
        fixedMob.SetPositionAllocator(pos);
        fixedMob.SetMobilityModel("ns3::ConstantPositionMobilityModel");
        fixedMob.Install(NodeContainer(gcsNode, relays));

        MobilityHelper um;
        if (topo == "multihop") {
            Ptr<ListPositionAllocator> up = CreateObject<ListPositionAllocator>();
            for (uint32_t i = 0; i < nUav; i++) up->Add(Vector(hops * spacing, 0, altitude));
            um.SetPositionAllocator(up);
            um.SetMobilityModel("ns3::ConstantPositionMobilityModel");
            for (uint32_t i = 0; i < nUav; i++) g_res[i].coord = hops;
        } else if (speed > 0) {
            um.SetMobilityModel("ns3::GaussMarkovMobilityModel", "Bounds",
                                BoxValue(Box(-radius, radius, -radius, radius, altitude - 30, altitude + 30)),
                                "TimeStep", TimeValue(Seconds(0.25)), "Alpha", DoubleValue(0.85),
                                "MeanVelocity", StringValue("ns3::UniformRandomVariable[Min=" + std::to_string(speed * 0.8) +
                                                            "|Max=" + std::to_string(speed * 1.2) + "]"),
                                "MeanDirection", StringValue("ns3::UniformRandomVariable[Min=0|Max=6.283185307]"),
                                "MeanPitch", StringValue("ns3::UniformRandomVariable[Min=-0.05|Max=0.05]"),
                                "NormalVelocity", StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=0.0|Bound=0.0]"),
                                "NormalDirection", StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=0.2|Bound=0.4]"),
                                "NormalPitch", StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=0.02|Bound=0.04]"));
            um.SetPositionAllocator("ns3::RandomBoxPositionAllocator", "X",
                                    StringValue("ns3::UniformRandomVariable[Min=" + std::to_string(-radius) + "|Max=" + std::to_string(radius) + "]"),
                                    "Y", StringValue("ns3::UniformRandomVariable[Min=" + std::to_string(-radius) + "|Max=" + std::to_string(radius) + "]"),
                                    "Z", StringValue("ns3::ConstantRandomVariable[Constant=" + std::to_string(altitude) + "]"));
            for (uint32_t i = 0; i < nUav; i++) g_res[i].coord = speed;
        } else if (nUav == 1) {
            Ptr<ListPositionAllocator> up = CreateObject<ListPositionAllocator>();
            up->Add(Vector(distance, 0, altitude));
            um.SetPositionAllocator(up);
            um.SetMobilityModel("ns3::ConstantPositionMobilityModel");
            g_res[0].coord = distance;
        } else {
            um.SetPositionAllocator("ns3::UniformDiscPositionAllocator", "rho", DoubleValue(radius), "Z",
                                    DoubleValue(altitude));
            um.SetMobilityModel("ns3::ConstantPositionMobilityModel");
            for (uint32_t i = 0; i < nUav; i++) g_res[i].coord = nUav;
        }
        um.Install(uavNodes);
    }

    /* ---- applications ---- */
    Ptr<GcsApp> gapp = CreateObject<GcsApp>();
    gapp->Setup(gcsParty, gcsCost);
    gcsNode.Get(0)->AddApplication(gapp);
    gapp->SetStartTime(Seconds(0));
    Ptr<UniformRandomVariable> jit = CreateObject<UniformRandomVariable>();
    double t0 = startAt + (topo == "multihop" && routing == "olsr" ? 15.0 : 0.0);
    for (uint32_t i = 0; i < nUav; i++) {
        Ptr<UavApp> a = CreateObject<UavApp>();
        a->Setup(uavParty[i], uavCost, InetSocketAddress(gcsAddr, GCS_PORT), GCS_ID, i, flags, Seconds(rtoS),
                 maxTries, Seconds(1.0 / tlmHz), Seconds(tlmDur), tlmBytes);
        uavNodes.Get(i)->AddApplication(a);
        a->SetStartTime(Seconds(t0 + jit->GetValue(0, jitter)));
    }

    FlowMonitorHelper fmh;
    Ptr<FlowMonitor> mon = fmh.InstallAll();
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();
    mon->CheckForLostPackets();
    uint64_t fmTx = 0, fmRx = 0, fmTxPk = 0, fmLost = 0;
    for (auto& kv : mon->GetFlowStats()) {
        fmTx += kv.second.txBytes;
        fmRx += kv.second.rxBytes;
        fmTxPk += kv.second.txPackets;
        fmLost += kv.second.lostPackets;
    }

    bool header = !std::ifstream(out).good();
    std::ofstream f(out, std::ios::app);
    if (header)
        f << "tag,topo,suite,mode,uav_profile,gcs_profile,n_uav,run,uav,coord,ok,err,hs_latency_ms,uav_est_ms,"
             "uav_cpu_ms,gcs_cpu_ms,gcs_queue_ms,tries_m1,tries_m3,m1,m2,m3,app_bytes_uav,app_bytes_gcs,"
             "tlm_sent,tlm_recv,tlm_delay_ms,fm_tx_bytes,fm_rx_bytes,fm_tx_pkts,fm_lost_pkts\n";
    for (uint32_t i = 0; i < nUav; i++) {
        UavResult& r = g_res[i];
        bool ok = r.gcsConfirm > 0;
        f << tag << "," << topo << "," << suiteName << "," << mode << "," << uavProfile << "," << gcsProfile << ","
          << nUav << "," << run << "," << i << "," << r.coord << "," << ok << "," << r.err << ","
          << (ok ? (r.gcsConfirm - r.start) * 1e3 : -1) << "," << (r.uavEst > 0 ? (r.uavEst - r.start) * 1e3 : -1)
          << "," << r.uavCpuMs << "," << r.gcsCpuMs << "," << r.gcsQueueMs << "," << r.triesM1 << "," << r.triesM3
          << "," << r.m1 << "," << r.m2 << "," << r.m3 << "," << r.bytesUav << "," << r.bytesGcs << ","
          << r.tlmSent << "," << r.tlmRecv << "," << (r.tlmRecv ? r.tlmDelaySum / r.tlmRecv * 1e3 : -1) << ","
          << fmTx << "," << fmRx << "," << fmTxPk << "," << fmLost << "\n";
    }
    Simulator::Destroy();
    return 0;
}
