// Licensed under Apache-2.0. Local HDTN extension, CCSDS 734.6-O-1 §§3–4.
#include "CcsCustody.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <set>
#include <stdexcept>
#include <sstream>
#include <openssl/sha.h>

namespace {
using Bytes = CcsCustody::Bytes;
using U = uint64_t;
constexpr auto CTEB = static_cast<BPV7_BLOCK_TYPE_CODE>(13);
/// Reject a complete operation on any parse, storage or configuration failure.
void require(bool ok) {
    if (!ok) throw std::runtime_error("invalid custody operation");
}
/// Configuration is decimal only. Reject partial reads, signs, zero and overflow.
U option(const char* name, U fallback = 0) {
    const char* raw = std::getenv(name);
    if (!raw) { require(fallback != 0); return fallback; }
    std::string value(raw);
    require(value.find_first_not_of("0123456789") == std::string::npos);
    U n = std::stoull(value);
    require(n > 0 && n <= INT64_MAX);
    return n;
}
/// Deterministic CBOR reader. Only the short, definite collection forms used
/// by this profile are supported. Never expand a range into sequence numbers.
struct Reader {
    const uint8_t* p;
    U left;
    explicit Reader(const Bpv7CanonicalBlock& h) : p(h.m_dataPtr), left(h.m_dataLength) {}
    uint8_t byte() { require(left != 0); --left; return *p++; }
    void expect(uint8_t b) { require(byte() == b); }
    U number(unsigned major = 0) {
        unsigned b = byte();
        require((b >> 5) == major);
        b &= 31;
        if (b < 24) return b;
        require(b <= 27);
        unsigned width = 1u << (b - 24);
        U n = 0;
        for (unsigned i = 0; i < width; ++i) n = (n << 8) | byte();
        require(width == 1 ? n >= 24 : n >= (U(1) << (4 * width)));
        return n;
    }
    void admin(U peer) {
        expect(0x82); expect(2); expect(0x82);
        require(number() == peer && number() == 0);
    }
};
/// Append an unsigned CBOR integer in its shortest encoding.
void put(Bytes& b, U n) {
    if (n < 24) { b.push_back(uint8_t(n)); return; }
    unsigned k = n <= 255 ? 0 : n <= 65535 ? 1 : n <= UINT32_MAX ? 2 : 3;
    b.push_back(uint8_t(24 + k));
    for (int i = (1 << k) - 1; i >= 0; --i) b.push_back(uint8_t(n >> (8*i)));
}
/// Encode the two-component IPN scheme-specific part used by these peers.
void eid(Bytes& b, U node, U service) {
    b.insert(b.end(), {0x82, 2, 0x82}); put(b, node); put(b, service);
}
/// All fixed SQL commands have checked completion, including COMMIT.
void sql(sqlite3* d, const char* cmd) {
    if (sqlite3_exec(d, cmd, nullptr, nullptr, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(d));
}
/// Scoped statement with transient bindings. No in-flight blob borrows an
/// ingress or SQLite buffer after the enclosing transaction finishes.
struct Query {
    sqlite3_stmt* q = nullptr;
    Query(sqlite3* d, const char* s) { require(sqlite3_prepare_v2(d,s,-1,&q,nullptr) == SQLITE_OK); }
    ~Query() { sqlite3_finalize(q); }
    Query(const Query&) = delete;
    void num(int i, U n) { require(n <= INT64_MAX && sqlite3_bind_int64(q,i,n) == SQLITE_OK); }
    void text(int i, const std::string& s) {
        require(sqlite3_bind_text(q,i,s.c_str(),int(s.size()),SQLITE_TRANSIENT) == SQLITE_OK);
    }
    void blob(int i, const void* p, U n) {
        require(sqlite3_bind_blob64(q,i,p,n,SQLITE_TRANSIENT) == SQLITE_OK);
    }
    bool row() {
        int rc = sqlite3_step(q);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE)
            throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(q)));
        return rc == SQLITE_ROW;
    }
    U value(int i) { return sqlite3_column_int64(q,i); }
};
/// Roll back even on allocation failure or a failed disk sync.
struct Transaction {
    sqlite3* d;
    explicit Transaction(sqlite3* db) : d(db) { sql(d,"BEGIN IMMEDIATE"); }
    void commit() { sql(d,"COMMIT"); d = nullptr; }
    ~Transaction() { if (d) sqlite3_exec(d,"ROLLBACK",nullptr,nullptr,nullptr); }
};
/// Determine remaining lifetime with a trustworthy DTN clock or Bundle Age.
/// Use the stricter bound when both are available and reject arithmetic wrap.
U expires(BundleViewV7& bv, U now) {
    auto& p = bv.m_primaryBlockView.header;
    U created = p.m_creationTimestamp.millisecondsSinceStartOfYear2000;
    U ttl = p.m_lifetimeMilliseconds;
    require(ttl && ttl < INT64_MAX - now && created <= now + 1000);
    U age = created && now > created ? now - created : 0;
    bool seen = false;
    for (auto& block : bv.m_listCanonicalBlockView) {
        if (auto* a = dynamic_cast<Bpv7BundleAgeCanonicalBlock*>(block.headerPtr.get())) {
            require(!seen); seen = true;
            age = std::max<U>(age, a->m_bundleAgeMilliseconds);
        }
    }
    require((created || seen) && age < ttl);
    return now + ttl - age;
}
/// Construct one immediate acceptance/refusal with a wrapped sequence
/// collection. BSID zero is represented by the original destination EID.
Bytes signal(U local, U peer, U stream, U seq, const cbhe_eid_t& dest, bool accepted, U serial) {
    Bytes body{0x82,13,0xa1,uint8_t(accepted ? 1 : 0x20),0x81,0x83};
    if (stream) put(body,stream); else eid(body,dest.nodeId,dest.serviceId);
    put(body,seq); body.insert(body.end(),{0x81,1});
    BundleViewV7 out;
    auto& p = out.m_primaryBlockView.header;
    p.m_bundleProcessingControlFlags = BPV7_BUNDLEFLAG::NOFRAGMENT | BPV7_BUNDLEFLAG::ADMINRECORD;
    p.m_sourceNodeId.Set(local,0); p.m_destinationEid.Set(peer,0); p.m_reportToEid.Set(0,0);
    p.m_creationTimestamp.SetTimeFromNow(); p.m_creationTimestamp.sequenceNumber = serial;
    p.m_lifetimeMilliseconds = 60000; p.m_crcType = BPV7_CRC_TYPE::CRC32C;
    out.m_primaryBlockView.SetManuallyModified();
    std::unique_ptr<Bpv7CanonicalBlock> payload(new Bpv7CanonicalBlock);
    payload->SetZero();
    payload->m_blockTypeCode = BPV7_BLOCK_TYPE_CODE::PAYLOAD;
    payload->m_blockNumber = 1; payload->m_crcType = BPV7_CRC_TYPE::CRC32C;
    payload->m_dataPtr = body.data(); payload->m_dataLength = body.size();
    out.AppendMoveCanonicalBlock(std::move(payload));
    require(out.Render(512));
    return std::move(out.m_frontBuffer);
}
}

CcsCustody::CcsCustody(U node, U maxBytes, Send fn) :
    db(nullptr,sqlite3_close), local(node), upstream(option("HDTN_CCS_UPSTREAM")),
    downstream(option("HDTN_CCS_DOWNSTREAM")), limit(maxBytes),
    retry(option("HDTN_CCS_RETRY_MS",30000)), capacity(option("HDTN_CCS_MAX_HELD",1024)),
    send(std::move(fn)) {
    require(local && local != downstream && upstream != downstream && local != upstream &&
            retry <= 86400000 && retry >= 100);
    auto path = std::getenv("HDTN_CCS_DB");
    require(path && path[0]=='/');
    sqlite3* handle = nullptr;
    int rc = sqlite3_open_v2(path,&handle,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_NOFOLLOW,nullptr);
    db.reset(handle); require(rc == SQLITE_OK);
    sqlite3_busy_timeout(handle,2000);
    sql(handle,"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"
        "CREATE TABLE IF NOT EXISTS binding(local INTEGER,up INTEGER,down INTEGER,serial INTEGER);"
        "CREATE TABLE IF NOT EXISTS offers(id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " subject TEXT UNIQUE, fingerprint BLOB, expires INTEGER, due INTEGER, wire BLOB);"
        "CREATE INDEX IF NOT EXISTS due_offers ON offers(due) WHERE wire IS NOT NULL;"
        "CREATE INDEX IF NOT EXISTS lifetime ON offers(expires);");
    Transaction tx(handle);
    Query init(handle,"INSERT INTO binding SELECT ?,?,?,0 WHERE NOT EXISTS (SELECT 1 FROM binding)");
    init.num(1,local); init.num(2,upstream); init.num(3,downstream); init.row();
    Query check(handle,"SELECT local,up,down FROM binding");
    require(check.row() && check.value(0)==local && check.value(1)==upstream &&
            check.value(2)==downstream && !check.row());
    // Preserve evidence of an actual prior attempt for late acceptances.
    // A new row that never reached the worker keeps the zero sentinel.
    sql(handle,"UPDATE offers SET due=1 WHERE wire IS NOT NULL AND due>0");
    tx.commit();
}
CcsCustody::~CcsCustody() { Stop(); }
void CcsCustody::Start() {
    std::lock_guard<std::mutex> guard(mutex);
    if (!stopping) worker = std::thread(&CcsCustody::Run,this);
}
void CcsCustody::Stop() {
    { std::lock_guard<std::mutex> guard(mutex); stopping = true; }
    wake.notify_all();
    if (worker.joinable()) worker.join();
}
bool CcsCustody::ValidateTransit(const BundleViewV7& bv) {
    bool seen = false;
    try {
        for (const auto& block : bv.m_listCanonicalBlockView) {
            if (block.headerPtr->m_blockTypeCode != CTEB) continue;
            require(!seen && !block.isEncrypted);
            seen = true;
            Reader r(*block.headerPtr);
            r.expect(0x83);
            r.number(); r.number();
            r.expect(0x82); r.expect(2); r.expect(0x82);
            require(r.number() != 0);
            r.number();
            require(!r.left);
        }
        return true;
    } catch (const std::exception&) { return false; }
}

CcsCustody::Bytes CcsCustody::Admit(BundleViewV7& bv) {
    auto& primary = bv.m_primaryBlockView.header;
    const auto dest = primary.m_destinationEid;
    require(dest.nodeId && dest.nodeId != local && primary.m_sourceNodeId.nodeId);
    BundleViewV7::Bpv7CanonicalBlockView* ct = nullptr;
    std::set<U> numbers;
    size_t ageGrowth = 0;
    // CTEB and age must be mutable. Reject offers that would invalidate a
    // signature or ciphertext by replacing a covered extension block.
    std::set<U> targets;
    for (auto& block : bv.m_listCanonicalBlockView) {
        auto& h = *block.headerPtr;
        require(h.m_blockNumber && numbers.insert(h.m_blockNumber).second);
        if (h.m_blockTypeCode == CTEB) { require(!ct && !block.isEncrypted); ct = &block; }
        // RFC 9171 §4.4.2. A retained age can widen at a CBOR integer
        // boundary. Reserve through the final live millisecond before
        // accepting custody. The byte-string prefix stays one octet for
        // all valid ages (1..9 octets), and the CRC width is unchanged.
        if (h.m_blockTypeCode == BPV7_BLOCK_TYPE_CODE::BUNDLE_AGE) {
            require(!block.isEncrypted && primary.m_lifetimeMilliseconds > 0);
            Bytes peak;
            put(peak, primary.m_lifetimeMilliseconds - 1);
            if (peak.size() > h.m_dataLength) ageGrowth = peak.size() - h.m_dataLength;
        }
        if (auto* asb = dynamic_cast<Bpv7AbstractSecurityBlock*>(&h))
            targets.insert(asb->m_securityTargets.begin(),asb->m_securityTargets.end());
    }
    require(ct);
    for (auto& block : bv.m_listCanonicalBlockView) {
        auto& h = *block.headerPtr;
        if (h.m_blockTypeCode == CTEB || h.m_blockTypeCode == BPV7_BLOCK_TYPE_CODE::BUNDLE_AGE ||
            h.m_blockTypeCode == BPV7_BLOCK_TYPE_CODE::PREVIOUS_NODE ||
            h.m_blockTypeCode == BPV7_BLOCK_TYPE_CODE::HOP_COUNT)
            require(!targets.count(h.m_blockNumber));
    }
    Reader r(*ct->headerPtr);
    r.expect(0x83);
    U seq = r.number(), stream = r.number();
    r.admin(upstream);
    require(!r.left);
    U now = TimestampUtil::GetMillisecondsSinceEpochRfc5050();
    U end = expires(bv,now);
    std::ostringstream id;
    id << stream << ':' << seq;
    if (!stream) id << ':' << dest.nodeId << ':' << dest.serviceId;
    // A replay may have a different age and Previous Node, but never a
    // different primary or protected payload. Keep a digest until expiry.
    Bytes immutable;
    auto append = [&](const boost::asio::const_buffer& view) {
        auto p = static_cast<const uint8_t*>(view.data());
        immutable.insert(immutable.end(),p,p+view.size());
    };
    append(bv.m_primaryBlockView.actualSerializedPrimaryBlockPtr);
    for (auto& block : bv.m_listCanonicalBlockView) {
        auto type = block.headerPtr->m_blockTypeCode;
        if (type != CTEB && type != BPV7_BLOCK_TYPE_CODE::BUNDLE_AGE &&
            type != BPV7_BLOCK_TYPE_CODE::PREVIOUS_NODE && type != BPV7_BLOCK_TYPE_CODE::HOP_COUNT)
            append(block.actualSerializedBlockPtr);
    }
    uint8_t digest[SHA256_DIGEST_LENGTH];
    require(SHA256(immutable.data(),immutable.size(),digest));
    auto d = db.get();
    Transaction tx(d);
    sql(d,"UPDATE binding SET serial=serial+1 WHERE serial<9223372036854775807");
    require(sqlite3_changes(d) == 1);
    Query serial(d,"SELECT serial FROM binding");
    require(serial.row());
    U reply = serial.value(0);
    Query seen(d,"SELECT fingerprint=? AND expires>? FROM offers WHERE subject=?");
    seen.blob(1,digest,sizeof digest); seen.num(2,now); seen.text(3,id.str());
    bool accepted = true;
    if (seen.row()) {
        require(seen.value(0) == 1);
    } else {
        Query count(d,"SELECT count(*) FROM offers WHERE wire IS NOT NULL");
        require(count.row());
        accepted = count.value(0) < capacity;
        if (accepted) {
            Query add(d,"INSERT INTO offers(subject,fingerprint,expires,due) VALUES(?,?,?,0)");
            add.text(1,id.str()); add.blob(2,digest,sizeof digest); add.num(3,end); add.row();
            U next = sqlite3_last_insert_rowid(d);
            // Reserve stream 1 for this database and never reuse a committed
            // sequence, even after deleting an expired replay identity.
            Bytes replacement{0x83};
            put(replacement,next); put(replacement,1); eid(replacement,local,0);
            ct->headerPtr->m_dataPtr = replacement.data();
            ct->headerPtr->m_dataLength = replacement.size();
            ct->headerPtr->m_crcType = BPV7_CRC_TYPE::CRC32C;
            ct->SetManuallyModified();
            require(bv.Render(bv.m_renderedBundle.size()+128) && bv.m_frontBuffer.size() <= limit);
            if (ageGrowth > limit - bv.m_frontBuffer.size())
                throw std::runtime_error("insufficient custody headroom for bundle age");
            Query hold(d,"UPDATE offers SET wire=? WHERE id=?");
            hold.blob(1,bv.m_frontBuffer.data(),bv.m_frontBuffer.size()); hold.num(2,next); hold.row();
            require(sqlite3_changes(d)==1);
        }
    }
    tx.commit();
    return signal(local,upstream,stream,seq,dest,accepted,reply);
}

void CcsCustody::Release(BundleViewV7& bv) {
    auto& p = bv.m_primaryBlockView.header;
    U now = TimestampUtil::GetMillisecondsSinceEpochRfc5050();
    require(p.m_sourceNodeId.nodeId==downstream && !p.m_sourceNodeId.serviceId &&
            p.m_destinationEid.nodeId==local && !p.m_destinationEid.serviceId &&
            !p.m_reportToEid.nodeId && !p.m_reportToEid.serviceId &&
            (U(p.m_bundleProcessingControlFlags) & ~U(6))==0);
    expires(bv,now);
    for (auto& b : bv.m_listCanonicalBlockView) {
        auto type = b.headerPtr->m_blockTypeCode;
        require(type == BPV7_BLOCK_TYPE_CODE::BUNDLE_AGE || type == BPV7_BLOCK_TYPE_CODE::PAYLOAD ||
                type == BPV7_BLOCK_TYPE_CODE::PREVIOUS_NODE);
    }
    auto& payload = *bv.m_listCanonicalBlockView.back().headerPtr;
    require(payload.m_crcType != BPV7_CRC_TYPE::NONE);
    Reader r(payload);
    r.expect(0x82); r.expect(13);
    U keys = r.number(5);
    require(keys <= 2);
    std::set<unsigned> dispositions;
    struct Range { U first, last; bool accept; };
    std::vector<Range> ranges;
    for (U k=0;k<keys;++k) {
        auto code = r.byte();
        require((code==1 || code==0x20) && dispositions.insert(code).second);
        U count = r.number(4);
        require(count <= 256);
        for (U j=0;j<count;++j) {
            r.expect(0x83);
            require(r.number()==1); // the only local outgoing BSID
            U start = r.number();
            require(r.left);
            bool compact = (*r.p >> 5)==0;
            U lengths = compact ? 1 : r.number(4);
            require(lengths && lengths <= 255 && (lengths & 1));
            for (U i=0;i<lengths;++i) {
                U length = r.number();
                require(length && length-1 <= UINT64_MAX-start);
                U last = start+(length-1);
                if (!(i & 1)) {
                    require(ranges.size()<512 && last<=INT64_MAX);
                    ranges.push_back({start,last,code==1});
                }
                require(last!=UINT64_MAX || i+1==lengths);
                start = last+1;
            }
        }
    }
    require(!r.left);
    std::sort(ranges.begin(),ranges.end(),[](const Range& a,const Range& b){return a.first<b.first;});
    auto d = db.get();
    Transaction tx(d);
    U previous = 0;
    for (const auto& range : ranges) {
        require(range.first > previous);
        previous = range.last;
        if (range.accept) {
            Query release(d,"UPDATE offers SET wire=NULL WHERE id BETWEEN ? AND ? AND due>0 AND wire IS NOT NULL AND expires>?");
            release.num(1,range.first); release.num(2,range.last); release.num(3,now); release.row();
        }
    }
    tx.commit();
}

bool CcsCustody::Process(BundleViewV7& bv, bool admin) {
    try {
        Bytes reply;
        {
            std::lock_guard<std::mutex> guard(mutex);
            require(!stopping && bv.m_primaryBlockView.header.m_crcType != BPV7_CRC_TYPE::NONE);
            if (admin) { Release(bv); return true; }
            reply = Admit(bv);
        }
        wake.notify_one();
        // A lost reply is recoverable from the durable duplicate identity.
        // No downstream/egress wait is allowed while holding the store lock.
        send(reply);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "HDTN CCS rejected: " << e.what() << std::endl;
        return false;
    }
}

void CcsCustody::Run() {
    auto d = db.get();
    std::unique_lock<std::mutex> lock(mutex);
    while (!stopping) {
        try {
            U now = TimestampUtil::GetMillisecondsSinceEpochRfc5050();
            Bytes frame;
            U delay = 1000;
            {
                Query purge(d,"DELETE FROM offers WHERE expires<=?");
                purge.num(1,now); purge.row();
                Query due(d,"SELECT id,due,wire,expires FROM offers WHERE wire IS NOT NULL ORDER BY due,id LIMIT 1");
                if (due.row()) {
                    if (due.value(1) > now) delay = std::min(delay,due.value(1)-now);
                    else {
                        const auto* data = static_cast<const uint8_t*>(sqlite3_column_blob(due.q,2));
                        int n = sqlite3_column_bytes(due.q,2);
                        require(data && n>0 && U(n)<=limit);
                        BundleViewV7 view;
                        require(view.CopyAndLoadBundle(data,n));
                        // Recompute age from the original expiry on every
                        // attempt, including elapsed time across a restart.
                        for (auto& block : view.m_listCanonicalBlockView) {
                            if (auto* age=dynamic_cast<Bpv7BundleAgeCanonicalBlock*>(block.headerPtr.get())) {
                                U lifetime = view.m_primaryBlockView.header.m_lifetimeMilliseconds;
                                if (lifetime >= due.value(3)-now)
                                    age->m_bundleAgeMilliseconds = lifetime-(due.value(3)-now);
                                block.SetManuallyModified();
                            }
                        }
                        require(view.Render(n+32) && view.m_frontBuffer.size()<=limit);
                        frame.swap(view.m_frontBuffer);
                        Query update(d,"UPDATE offers SET due=? WHERE id=?");
                        update.num(1,now+retry); update.num(2,due.value(0)); update.row();
                    }
                }
            }
            if (frame.empty()) wake.wait_for(lock,std::chrono::milliseconds(delay));
            else {
                lock.unlock();
                send(frame);
                lock.lock();
            }
        } catch (const std::exception& e) {
            if (!lock.owns_lock()) lock.lock();
            std::cerr << "HDTN CCS retry: " << e.what() << std::endl;
            wake.wait_for(lock,std::chrono::milliseconds(1000));
        }
    }
}
