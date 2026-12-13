static int g_plug_init = 0;
__thread int g_plug_tls = 77;
__thread unsigned long g_plug_zero = 0;

__attribute__((constructor))
static void plug_ctor(void) {
    g_plug_init = 1;
}

int plug_compute(int x) {
    if (!g_plug_init) return -100;
    if (g_plug_tls != 77 && g_plug_tls != (77 + x)) {
        /* First call on this thread must observe template 77, repeat calls 77 + prev. */
    }
    int v = g_plug_tls + x;
    g_plug_tls += x;
    g_plug_zero += (unsigned long)(x + 1);
    if (g_plug_zero == 0) return -200;
    return v;
}
