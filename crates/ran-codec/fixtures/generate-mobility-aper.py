import asn1tools
asn='''Fixture DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Criticality ::= ENUMERATED { reject, ignore, notify }
Message ::= SEQUENCE { procedure INTEGER(0..255), criticality Criticality, value OCTET STRING }
PDU ::= CHOICE { initiating Message, successful Message, unsuccessful Message, ... }
IE ::= SEQUENCE { id INTEGER(0..65535), criticality Criticality, value OCTET STRING }
Body ::= SEQUENCE { ies SEQUENCE (SIZE(0..65535)) OF IE, ... }
AMF ::= INTEGER(0..1099511627775)
RAN ::= INTEGER(0..4294967295)
Pair ::= SEQUENCE { amf AMF, ran RAN, extensions OCTET STRING OPTIONAL, ... }
UeIds ::= CHOICE { pair Pair, amf AMF, extensions OCTET STRING }
CauseRadio ::= ENUMERATED { unspecified(0), txnreloc(1), successful(2), ngran(3), cn(4), cancelled(5), partial(6), v7(7), v8(8), v9(9), v10(10), v11(11), v12(12), v13(13), v14(14), v15(15), v16(16), v17(17), v18(18), v19(19), inactivity(20), radioLost(21), v22(22), v23(23), v24(24), v25(25), v26(26), v27(27), v28(28), v29(29), v30(30), v31(31), v32(32), v33(33), v34(34), v35(35), v36(36), v37(37), v38(38), v39(39), v40(40), v41(41), v42(42), v43(43), v44(44), ..., extra(45) }
Cause ::= CHOICE { radio CauseRadio, transport NULL, nas NULL, protocol NULL, misc NULL, extensions OCTET STRING }
Stmsi ::= SEQUENCE { set BIT STRING(SIZE(10)), pointer BIT STRING(SIZE(6)), tmsi OCTET STRING(SIZE(4)), extensions OCTET STRING OPTIONAL, ...}
PagingIdentity ::= CHOICE { stmsi Stmsi, extensions OCTET STRING }
Tai ::= SEQUENCE { plmn OCTET STRING(SIZE(3)), tac OCTET STRING(SIZE(3)), extensions OCTET STRING OPTIONAL, ...}
TaiItem ::= SEQUENCE { tai Tai, extensions OCTET STRING OPTIONAL, ...}
TaiList ::= SEQUENCE (SIZE(1..16)) OF TaiItem
END'''
c=asn1tools.compile_string(asn,'per')
def x(t,v): return c.encode(t,v)
def ie(i,cr,v):return {'id':i,'criticality':cr,'value':v}
def outer(p,cr,success,ies):return x('PDU',('successful' if success else 'initiating',{'procedure':p,'criticality':cr,'value':x('Body',{'ies':ies})}))
amf=0x0102030405;ran=0x01020304
pair=x('UeIds',('pair',{'amf':amf,'ran':ran}))
reason=x('Cause',('radio','inactivity'))
st=x('PagingIdentity',('stmsi',{'set':(bytes.fromhex('0080'),10),'pointer':(bytes.fromhex('0c'),6),'tmsi':bytes.fromhex('00000007')}))
tai=x('TaiList',[{'tai':{'plmn':bytes.fromhex('99f907'),'tac':bytes.fromhex('000001')}}])
print('pair',pair.hex(),'reason',reason.hex(),'st',st.hex(),'tai',tai.hex())
print('command',outer(41,'reject',False,[ie(114,'reject',pair),ie(15,'ignore',reason)]).hex())
print('complete',outer(41,'reject',True,[ie(10,'ignore',x('AMF',amf)),ie(85,'ignore',x('RAN',ran))]).hex())
print('request',outer(42,'ignore',False,[ie(10,'reject',x('AMF',amf)),ie(85,'reject',x('RAN',ran)),ie(15,'ignore',reason)]).hex())
print('paging',outer(24,'ignore',False,[ie(115,'ignore',st),ie(103,'ignore',tai)]).hex())
print('stmsi-no-choice',x('Stmsi',{'set':(bytes.fromhex('0080'),10),'pointer':(bytes.fromhex('0c'),6),'tmsi':bytes.fromhex('00000007')}).hex())
