// The build inlines these WebAssembly binaries as base64 text (esbuild "base64" loader).
declare module 'zxing-wasm/reader/zxing_reader.wasm' {
  const base64: string;
  export default base64;
}
declare module '@cornerstonejs/codec-openjpeg/decodewasm' {
  const base64: string;
  export default base64;
}
declare module '@cornerstonejs/codec-openjpeg/decodewasmjs' {
  export interface FrameInfo {
    width: number;
    height: number;
    bitsPerSample: number;
    componentCount: number;
    isSigned: boolean;
  }
  export interface J2KDecoder {
    getEncodedBuffer(length: number): Uint8Array;
    decode(): void;
    getDecodedBuffer(): Uint8Array;
    getFrameInfo(): FrameInfo;
    getColorSpace(): number;
    delete(): void;
  }
  export interface OpenJpegModule {
    J2KDecoder: new () => J2KDecoder;
  }
  const factory: (overrides: { wasmBinary: ArrayBuffer; print?: (s: string) => void; printErr?: (s: string) => void }) => Promise<OpenJpegModule>;
  export default factory;
}
