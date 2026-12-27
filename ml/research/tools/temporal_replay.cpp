// Research-only driver; production runtime and defaults are unchanged.
#include "intriqo/capture/capture.hpp"
#include "intriqo/protocol/protocol_parser.hpp"
#include "intriqo/pipeline/pipeline_impl.hpp"
#include "intriqo/detection/detector_registry.hpp"
#include <fstream>
#include <iostream>
#include <algorithm>
#include <thread>
using namespace intriqo;
struct ClockSink : transport::FlowFeatureSink {
 transport::FileFlowFeatureSink file;
 std::ofstream ledger;
 long long logical=0; unsigned long long ordinal=0, packet=0;
 ClockSink(std::string out):file(out+"/features.jsonl",65536),ledger(out+"/enqueue.jsonl"){}
 bool submit(const features::FlowFeatureRecord& r) noexcept override {
  const bool ok=file.submit(r);
  ledger<<"{\"flow_id\":"<<r.flow_id<<",\"ordinal\":"<<++ordinal<<",\"packet_ordinal\":"<<packet<<",\"logical_ns\":"<<logical<<",\"accepted\":"<<(ok?"true":"false")<<"}\n";
  return ok;
 }
 bool flush() noexcept override {ledger.flush();return file.flush();}
 transport::FlowFeatureSinkStatistics statistics() const noexcept override{return file.statistics();}
};
int main(int argc,char**argv){
 try{
 if(argc<5) throw std::runtime_error("usage: temporal_replay paced|virtual output timeout_seconds pcap...");
 const bool paced=std::string(argv[1])=="paced";
 if(!paced && std::string(argv[1])!="virtual") throw std::runtime_error("invalid mode");
 auto sink=std::make_shared<ClockSink>(argv[2]);
 pipeline::PipelineImpl pipe(std::make_unique<detection::DetectorRegistry>(),Duration{std::stod(argv[3])},100000,sink,"00000000-0000-4000-8000-000000000005",false);
 protocol::IPv4Parser parser; unsigned long long late=0, invalid=0; long long previous=0;
 bool anchored=false; long long first_ns=0; std::chrono::steady_clock::time_point origin;
 std::ofstream packets(std::string(argv[2])+"/packets.jsonl");
 for(int i=4;i<argc;++i){
 capture::PcapReplaySource source({argv[i],paced});
 source.set_callback([&](packet::PacketView p){
 auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(p.timestamp.time_since_epoch()).count();
 if(!anchored){anchored=true;first_ns=ns;origin=std::chrono::steady_clock::now();}
 if(paced && ns>first_ns) std::this_thread::sleep_until(origin+std::chrono::nanoseconds(ns-first_ns));
 if(previous && ns<previous) ++late; previous=ns; sink->logical=std::max(sink->logical,static_cast<long long>(ns)); ++sink->packet;
 packets<<"{\"ordinal\":"<<sink->packet<<",\"event_ns\":"<<ns<<"}\n";
 if(auto parsed=parser.parse(p)) pipe.ingest(*parsed); else ++invalid;
 });source.start();
 }
 pipe.flush();auto s=pipe.statistics();auto q=s.feature_stream;
 std::cout<<"{\"packets\":"<<sink->packet<<",\"late\":"<<late<<",\"invalid\":"<<invalid<<",\"expired\":"<<s.flows_expired<<",\"flushed\":"<<s.flows_flushed<<",\"written\":"<<q.records_written<<",\"dropped\":"<<q.records_dropped<<",\"overflows\":"<<q.queue_overflows<<",\"generation_failures\":"<<s.feature_generation_failures<<"}\n";
 return q.records_dropped || s.feature_generation_failures ? 2:0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}
}
