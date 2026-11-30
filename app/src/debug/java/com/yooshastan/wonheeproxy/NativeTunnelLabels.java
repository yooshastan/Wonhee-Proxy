package com.yooshastan.wonheeproxy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/** Local-only display metadata, bound to exact encrypted-profile identity.
 * Never use these values as routing authority or include them in exports. */
final class NativeTunnelLabels {
    static final int MAX=48;
    static String normalize(String value){
        if(value==null)throw new IllegalArgumentException();
        String s=value.trim();
        if(s.length()>MAX||s.codePoints().anyMatch(c->Character.isISOControl(c)||Character.getType(c)==Character.FORMAT
            ||Character.getType(c)==Character.SURROGATE||Character.getType(c)==Character.LINE_SEPARATOR||Character.getType(c)==Character.PARAGRAPH_SEPARATOR))
            throw new IllegalArgumentException();
        return s;
    }
    static String identity(String canonical)throws Exception{
        if(canonical==null||canonical.isEmpty())throw new IllegalArgumentException();
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8)));
    }
    static String boundLabel(String current,String saved,String label){
        if(current==null||!current.equals(saved))return "";
        try{return normalize(label);}catch(IllegalArgumentException e){return "";}
    }
    private NativeTunnelLabels(){}
}
