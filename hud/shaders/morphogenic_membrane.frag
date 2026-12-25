#version 440

layout(location = 0) in vec2 qt_TexCoord0;
layout(location = 0) out vec4 fragColor;

layout(std140, binding = 0) uniform buf {
    mat4 qt_Matrix;
    float qt_Opacity;
    float uTime;
    float uTaintMask;
    vec2 uResolution;
} ubuf;

const float PI = 3.14159265359;

// 3D Fresnel ferrofluid SDF with hexagonal magnetic spikes and chromatic taint split.
float hexSpikes(vec2 p, float t, float taint) {
    float angle = atan(p.y, p.x);
    float sector = cos(angle * 6.0 + t * (1.2 + taint * 3.0));
    return 0.04 * (1.0 + taint * 1.5) * sector;
}

void main() {
    vec2 uv = qt_TexCoord0 * 2.0 - 1.0;
    float aspect = max(0.01, ubuf.uResolution.x / max(1.0, ubuf.uResolution.y));
    uv.x *= aspect;

    float t = ubuf.uTime;
    float taint = clamp(ubuf.uTaintMask, 0.0, 3.0) / 3.0;
    float r = length(uv);
    float sdf = r - (0.62 + hexSpikes(uv, t, taint));
    float alpha = 1.0 - smoothstep(-0.04, 0.08, sdf);

    // Fresnel rim lighting over dark ferrofluid core.
    float nz = sqrt(max(0.0, 1.0 - min(1.0, r * r)));
    float fresnel = pow(1.0 - nz, 2.5);

    vec3 baseCol = mix(vec3(0.06, 0.14, 0.24), vec3(0.95, 0.22, 0.18), taint);
    vec3 rimCol = mix(vec3(0.22, 0.78, 1.00), vec3(1.00, 0.45, 0.12), taint);

    // Subtle chromatic RGB split when CaMeL taint is active.
    float split = taint * 0.025 * sin(t * 9.0 + uv.y * 8.0);
    vec3 col = baseCol + fresnel * rimCol;
    col.r += split;
    col.b -= split;

    // Clamp color to [0,1] range for premultiplied alpha compatibility.
    col = clamp(col, vec3(0.0), vec3(1.0));

    // Qt 6 QRHI premultiplied alpha calculation with opacity blending.
    float finalAlpha = clamp(alpha * (0.72 + 0.28 * fresnel) * ubuf.qt_Opacity, 0.0, 1.0);
    fragColor = vec4(col * finalAlpha, finalAlpha);
}
