/* Diagnostic only: choose the public FFTW_ESTIMATE planning flag, preserving
 * FFT transform dimensions, buffers, sign and all other flags. No LTE
 * protocol or samples are modified. Opt-in via LD_PRELOAD in RF-less test. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fftw3.h>
#include <stdlib.h>
static unsigned flags(unsigned original) {
    return (original & ~(FFTW_PATIENT|FFTW_EXHAUSTIVE)) | FFTW_ESTIMATE;
}
fftwf_plan fftwf_plan_dft_1d(int n,fftwf_complex *in,fftwf_complex *out,int sign,unsigned f) {
    static fftwf_plan (*real)(int,fftwf_complex*,fftwf_complex*,int,unsigned);
    if(!real) real=dlsym(RTLD_NEXT,"fftwf_plan_dft_1d");
    if(!real) abort();
    return real(n,in,out,sign,flags(f));
}
fftwf_plan fftwf_plan_guru_dft(int rank,const fftwf_iodim *dims,int rank2,const fftwf_iodim *dims2,fftwf_complex *in,fftwf_complex *out,int sign,unsigned f) {
    static fftwf_plan (*real)(int,const fftwf_iodim*,int,const fftwf_iodim*,fftwf_complex*,fftwf_complex*,int,unsigned);
    if(!real) real=dlsym(RTLD_NEXT,"fftwf_plan_guru_dft");
    if(!real) abort();
    return real(rank,dims,rank2,dims2,in,out,sign,flags(f));
}
fftwf_plan fftwf_plan_r2r_1d(int n,float *in,float *out,fftwf_r2r_kind kind,unsigned f) {
    static fftwf_plan (*real)(int,float*,float*,fftwf_r2r_kind,unsigned);
    if(!real) real=dlsym(RTLD_NEXT,"fftwf_plan_r2r_1d");
    if(!real) abort();
    return real(n,in,out,kind,flags(f));
}
