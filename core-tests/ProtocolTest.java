package com.yooshastan.yscore.integration;
import java.util.Arrays;
public final class ProtocolTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        byte[] golden=RequestFrame.negotiate().encode();
        check(golden.length==44);check(Arrays.equals(golden,RequestFrame.decode(golden).encode()));
        for(int i=0;i<golden.length;i++){byte[] v=golden.clone();v[i]^=(byte)255;
            try{RequestFrame.decode(v);throw new AssertionError("bad negotiation accepted");}catch(IllegalArgumentException expected){}
        }
        byte[] sid=new byte[16];sid[0]=1;
        for(int op=2;op<=7;op++){
            byte[] p=op==4?new byte[18]:new byte[0];
            RequestFrame f=new RequestFrame(op,2,1,op==2?new byte[16]:sid,op==3||op==4?-1L:0,p);
            check(Arrays.equals(f.encode(),RequestFrame.decode(f.encode()).encode()));
        }
        for(int mask=0;mask<4;mask++)check(CapabilityOffer.decode(CapabilityOffer.encode(mask))==mask);
        byte[] positive=CapabilityOffer.encode(3);
        positive[21]=1;
        try{CapabilityOffer.decode(positive);throw new AssertionError("duplicate accepted");}catch(IllegalArgumentException expected){}
        byte[] unknown=CapabilityOffer.encode(1);unknown[19]=2;
        try{CapabilityOffer.decode(unknown);throw new AssertionError("unknown schema");}catch(IllegalArgumentException expected){}
        byte[] offer=CapabilityOffer.encodeDisabled();check(CapabilityOffer.isDisabledOffer(offer));
        for(int i=0;i<offer.length;i++){byte[] v=offer.clone();v[i]^=1;check(!CapabilityOffer.isDisabledOffer(v));}
    }
}
