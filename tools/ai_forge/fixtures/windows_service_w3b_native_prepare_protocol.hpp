#pragma once
#include "windows_service_w3b_startup_contract.hpp"
namespace native_prepare_protocol {
using namespace w3b_startup;
inline bool mode(int argc,const wstring& value){return (argc==5&&value==L"native-prepare-parent")||(argc==9&&value==L"native-prepare-only");}
inline bool nonce(const std::string&s){if(s.size()!=64)return false;bool nonzero=false;for(char c:s){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;nonzero|=c!='0';}return nonzero;}
inline bool prefix(const fixed_scope& s,const identity& shim,const identity& parent,std::string& out){out.clear();if(!s.valid()||!role(shim,s.bootstrap(),s.bootstrap_sha,true)||!role(parent,s.bootstrap(),s.bootstrap_sha,false)||shim.pid==parent.pid||shim.session!=parent.session||shim.user!=parent.user||parent.birth>shim.birth)return false;out=" ";for(wchar_t c:s.run)out.push_back(static_cast<char>(c));out+=" ";for(wchar_t c:s.manifest_sha)out.push_back(static_cast<char>(c));out+=" "+std::to_string(shim.pid)+" "+std::to_string(shim.birth)+" "+std::to_string(parent.pid)+" "+std::to_string(parent.birth)+" ";return true;}
inline bool challenge(const std::string& frame,const std::string& suffix,std::string& out){out.clear();std::string prefix="W3B-NATIVE-PREPARE-CHALLENGE"+suffix;if(frame.size()!=prefix.size()+65||frame.compare(0,prefix.size(),prefix)!=0||frame.back()!='\n')return false;std::string token=frame.substr(prefix.size(),64);if(!nonce(token))return false;out=token;return true;}
}
