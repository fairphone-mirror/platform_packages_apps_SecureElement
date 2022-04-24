/*
    Copyright (c) 2014, The Linux Foundation. All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are
    met:
        * Redistributions of source code must retain the above copyright
          notice, this list of conditions and the following disclaimer.
        * Redistributions in binary form must reproduce the above
          copyright notice, this list of conditions and the following
          disclaimer in the documentation and/or other materials provided
          with the distribution.
        * Neither the name of The Linux Foundation nor the names of its
          contributors may be used to endorse or promote products derived
          from this software without specific prior written permission.

   THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
   ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
   BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
   SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
   OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
   IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

package com.android.se.security.arf.pkcs15;

import com.android.se.security.arf.DERParser;
import com.android.se.security.arf.SecureElement;
import com.android.se.security.arf.SecureElementException;
import com.android.se.internal.Util;
import com.android.se.security.arf.pkcs15.PKCS15Exception;
import java.io.IOException;

import android.util.Log;
import android.util.Log;
import java.util.ArrayList;
import java.util.Arrays;

/**
 * EF_CDF related features
 ***************************************************/
public class EFCDF extends EF {

    public static final String TAG = "SecureElement ACE ARF";
    // Standardized ID for EF_CDF file

    // Modified by binjian.tu.hz for ts27 15.5.3.1.2-CDF is 5205 on 2016/05/18 BEGIN
    public static final byte[] EFCDF_PATH_2 = { 0x50,0x03 };
    public static final byte[] EFCDF_PATH_1 = { 0x52,0x05 };
    //public byte[] cdf_path_a5 = null; TS27 5.3.2.1
    public byte [] tcf_path = null;
    public final ArrayList<byte[]> CertBytes = new ArrayList<byte[]>();
    // Modified by binjian.tu.hz for Defect#2151889 on 2016/05/18 END

    public final ArrayList<byte[]> x509Bytes = new ArrayList<byte[]>();
    private short DerIndex, DerSize  = 0;

    public byte[] isx509(byte[] buffer) throws PKCS15Exception {
        DerSize = (short)buffer.length;
        x509Bytes.clear();
        CertBytes.clear();
        byte[] start =null;
        byte[] size = new byte[4];
        byte tcf_path_1 = 0x20;
        byte tcf_path_2 = 0x03;

        DERParser DER=new DERParser(buffer);
        if (DerIndex==DerSize) return null;
        while(++DerIndex<DerSize) {
           // Modified by binjian.tu.hz for Defect#2151889 on 2016/05/18 BEGIN
           // if ((buffer[DerIndex] == (byte)0x20) && (buffer[DerIndex+1] == (byte)0x03)) {
           if (tcf_path != null) {
               tcf_path_1 = tcf_path[0];
               tcf_path_2 = tcf_path[1];
               Log.d(TAG, "isx509 tcf_path = " + tcf_path_1+", "+tcf_path_2 );
           }
            Log.d(TAG, "DerIndex =" + DerIndex + "DerSize = " + DerSize);
           if ((buffer[DerIndex] == (byte)tcf_path_1) && (buffer[DerIndex+1] == (byte)tcf_path_2) ) {
                if (DerSize - 1  == DerIndex + 1) {
                    Log.d(TAG, "there had no more data to prase cdf, should break!!!");
                    break;
                }
            // Modified by binjian.tu.hz for Defect#2151889 on 2016/05/18 END
                if (buffer[DerIndex+3] == 0x01) {
                    start = new byte[]{ buffer[DerIndex+4] };
                    size =  new byte[]{ buffer[DerIndex+7],  buffer[DerIndex+8] };
                } else if ( buffer[DerIndex+3] == 0x02) {
                    start = new byte[]{ buffer[DerIndex+4], buffer[DerIndex+5] };
                    size =  new byte[]{ buffer[DerIndex+8],  buffer[DerIndex+9] };
                } else {
                // BEGIN Added by binjian.tu on 2018/11/16 for TS.27 UL
                    Log.d(TAG, "Found x509 !!!!  but can not found cert lenth, contine!!!");
                    continue;
                }
                // END Added by binjian.tu on 2018/11/16 for TS.27 UL
                byte[] Certbuff = new byte[4];
                Log.d(TAG, "Found x509 !!!!  start.length " + start.length);
                if (start.length == 1) {
                    System.arraycopy(start,0,Certbuff,1,start.length);
                    System.arraycopy(size,0,Certbuff,start.length + 1,size.length);
                } else {
                    System.arraycopy(start,0,Certbuff,0,start.length);
                    System.arraycopy(size,0,Certbuff,start.length,size.length);
                }
                Log.d(TAG, "Found x509 !!!!  start after the byte " + byteArrayToHex(start) + " size : " + byteArrayToHex(size));
                x509Bytes.add(Certbuff);
           } else if ((buffer[DerIndex] ==(byte)0x30) && (buffer[DerIndex+2] == (byte)0x04) && (buffer[DerIndex+3] == 0x02)){
                tcf_path = new byte[]{ buffer[DerIndex+4],  buffer[DerIndex+5] };
                Log.d(TAG, "isx509 tcf_path find = " + byteArrayToHex(tcf_path));
                // BEGIN Added by binjian.tu on 2018/11/16 for TS.27 UL
                CertBytes.add(tcf_path);
                // END Added by binjian.tu on 2018/11/16 for TS.27 UL
           }
        }
        return null;
    }

    public ArrayList<byte[]> returnCouples() {
        return x509Bytes;
    }

    // BEGIN Added by binjian.tu on 2018/11/16 for TS.27 UL
    public ArrayList<byte[]> returnCerts() {
        return CertBytes;
    }
    // END Added by binjian.tu on 2018/11/16 for TS.27 UL

    public static String byteArrayToHex(byte[] a) {
        if (a == null) return null;
        StringBuilder sb = new StringBuilder(a.length * 2);
        for (byte b: a)
            sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    // Added by binjian.tu.hz for Defect#2151889 on 2016/05/18 BEGIN
    /*public void setCDFPath(byte[] cdf) {
        if (cdf == null)
            return;
        if (cdf.length != 2)
            return;
        Log.d(TAG, "setCDFPath cdf = " + byteArrayToHex(cdf) );
        cdf_path_a5 = cdf;
        Log.d(TAG, "setCDFPath cdf_path_a5 = " + byteArrayToHex(cdf_path_a5) );
    }*/ // TS27 5.3.2.1

    public byte[] getTCFPath(){
        return tcf_path;
    }
    // Added by binjian.tu.hz for Defect#2151889 on 2016/05/18 END

    /**
     * Constructor
     * @param secureElement SE on which ISO7816 commands are applied
     */
    public EFCDF(SecureElement handle) {
        super(handle);
    }

    // TS27 5.3.2.1 by binjian.tu on 2017/04/21 BEGIN
    public boolean checkCDF(byte[] path) throws PKCS15Exception, SecureElementException, IOException {
        Log.d(TAG,"Analysing EF_CDF...");
        if (path != null && path.length == 2) {
            return analyzeCDF(path);
        }
        
        if (analyzeCDF(EFCDF_PATH_1)) {
            // try EFCDF_PATH_2
            Log.d(TAG, "try " + byteArrayToHex(path) + ":" + (selectFile(EFCDF_PATH_2) == APDU_SUCCESS));
            return true;
        } else {
            return analyzeCDF(EFCDF_PATH_2);
        }
    }

    /**
     * Selects and Analyses EF_ODF file
     * @return Path to "EF_DODF" from "DODF Tag" entry;
     *             <code>null</code> otherwise
     */
    private boolean analyzeCDF(byte[] path) throws PKCS15Exception, SecureElementException, IOException {
        Log.d(TAG,"Analysing EF_CDF by " + byteArrayToHex(path));
        /*byte[] path = null;
        if (cdf_path_a5 !=null && cdf_path_a5.length ==2)
            path = cdf_path_a5;
        else
            path = EFCDF_PATH;*/
            
        if (selectFile(path)!= APDU_SUCCESS) {
            Log.d(TAG,"EF_CDF not found!!");
            return false;
        } else {
            isx509(readBinary(0,Util.END));
            // BEGIN Added by binjian.tu on 2018/11/16 for TS.27 UL
            if (CertBytes.size() == 0) {
              Log.d(TAG,"x509Bytes is null should return false!!");
              return false;
            }
            // END Added by binjian.tu on 2018/11/16 for TS.27 UL
            return true;
        }
    }
    // TS27 5.3.2.1 by binjian.tu on 2017/04/21 END
}
