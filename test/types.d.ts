// Minimal declarations for untyped test-only packages.
declare module 'qrcode' {
  interface QRCodeModel {
    version: number;
    modules: { size: number; get(row: number, col: number): number };
  }
  const QRCode: {
    create(data: string | { data: Uint8Array; mode: 'byte' }[], opts: { version?: number; errorCorrectionLevel?: string }): QRCodeModel;
  };
  export default QRCode;
}
declare module 'pngjs' {
  export class PNG {
    constructor(opts: { width: number; height: number });
    width: number;
    height: number;
    data: Buffer;
    static sync: { write(png: PNG): Buffer; read(buf: Uint8Array): PNG };
  }
}
