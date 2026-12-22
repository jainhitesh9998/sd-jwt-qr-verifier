// Live camera scanning: rear camera at high resolution, a square guide, hints when nothing is
// read, torch, zoom and camera switch when the device has them. The stream always stops on
// success, cancel, or when the page is hidden.

import type { Decoder } from './worker.ts';

export type CameraProblem = 'insecure' | 'unsupported' | 'denied' | 'no-camera' | 'busy' | 'failed';

export class CameraError extends Error {
  readonly problem: CameraProblem;
  constructor(problem: CameraProblem, message: string) {
    super(message);
    this.problem = problem;
  }
}

interface TorchCapabilities extends MediaTrackCapabilities {
  torch?: boolean;
  zoom?: { min: number; max: number; step?: number };
  focusMode?: string[];
}

export interface CameraUi {
  video: HTMLVideoElement;
  onHint(text: string, stage: number): void;
  onControls(c: { torch: boolean; zoom: boolean; switchable: boolean }): void;
}

export const HINTS = [
  'Hold the card flat and fill the square with the code.',
  'Move closer until the code fills the square.',
  'Avoid glare: tilt the card a little, or move away from bright light.',
  'Still nothing? Take a photo of the code with your camera app and choose it instead.',
];

export class CameraScanner {
  private stream: MediaStream | null = null;
  private track: MediaStreamTrack | null = null;
  private running = false;
  private stopped = false;
  private devices: MediaDeviceInfo[] = [];
  private deviceIndex = -1;
  private torchOn = false;
  private zoomed = false;
  private hintTimer: ReturnType<typeof setInterval> | null = null;
  private startedAt = 0;
  private frames = 0;
  private readonly ui: CameraUi;
  private readonly decoder: Decoder;

  constructor(ui: CameraUi, decoder: Decoder) {
    this.ui = ui;
    this.decoder = decoder;
  }

  static check(): void {
    if (!window.isSecureContext) {
      throw new CameraError('insecure', 'The camera only works when this page is opened from this device or over a secure (https) connection.');
    }
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      throw new CameraError('unsupported', 'This browser cannot use the camera here.');
    }
  }

  private async open(deviceId?: string): Promise<void> {
    const video: MediaTrackConstraints = deviceId
      ? { deviceId: { exact: deviceId }, width: { ideal: 2560 }, height: { ideal: 1440 } }
      : { facingMode: { ideal: 'environment' }, width: { ideal: 2560 }, height: { ideal: 1440 } };
    let stream: MediaStream;
    // The permission question can be answered after the person has cancelled: then the camera
    // must be switched off at once, and nothing else may happen.
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: false, video });
    } catch (e) {
      if (this.stopped) return;
      const name = (e as DOMException).name;
      if (name === 'NotAllowedError' || name === 'SecurityError') {
        throw new CameraError('denied', 'Camera access is blocked for this page.');
      }
      if (name === 'NotFoundError' || name === 'OverconstrainedError' || name === 'DevicesNotFoundError') {
        throw new CameraError('no-camera', 'No camera was found on this device.');
      }
      if (name === 'NotReadableError' || name === 'AbortError') {
        throw new CameraError('busy', 'The camera is being used by another app.');
      }
      throw new CameraError('failed', 'The camera could not be started.');
    }
    if (this.stopped) {
      for (const t of stream.getTracks()) t.stop();
      return;
    }
    this.closeStream();
    this.stream = stream;
    this.track = stream.getVideoTracks()[0] ?? null;
    const v = this.ui.video;
    v.srcObject = stream;
    v.muted = true;
    v.setAttribute('playsinline', '');
    await v.play().catch(() => undefined);
    const caps = (this.track?.getCapabilities?.() ?? {}) as TorchCapabilities;
    if (caps.focusMode?.includes('continuous')) {
      await this.track?.applyConstraints({ advanced: [{ focusMode: 'continuous' } as MediaTrackConstraintSet] }).catch(() => undefined);
    }
    if (this.stream !== stream) return;
    this.torchOn = false;
    this.zoomed = false;
    if (this.devices.length === 0) {
      try {
        this.devices = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === 'videoinput');
      } catch {
        this.devices = [];
      }
    }
    if (this.stream !== stream) return;
    this.ui.onControls({ torch: !!caps.torch, zoom: !!caps.zoom && caps.zoom.max >= 1.5, switchable: this.devices.length > 1 });
  }

  /** Starts the camera and scans until a code is read; resolves with its text, or null when stopped. */
  async start(): Promise<string | null> {
    CameraScanner.check();
    await this.open();
    if (this.stopped) return null;
    this.running = true;
    this.startedAt = performance.now();
    this.frames = 0;
    this.ui.onHint(HINTS[0], 0);
    let stage = 0;
    this.hintTimer = setInterval(() => {
      const s = Math.min(3, Math.floor((performance.now() - this.startedAt) / 5000));
      if (s !== stage) {
        stage = s;
        this.ui.onHint(HINTS[s], s);
      }
    }, 500);
    try {
      while (this.running) {
        const text = await this.scanFrame();
        if (text && this.running) return text;
        await new Promise((r) => setTimeout(r, 40));
      }
      return null;
    } finally {
      this.stop();
    }
  }

  private async scanFrame(): Promise<string | null> {
    const v = this.ui.video;
    const w = v.videoWidth;
    const h = v.videoHeight;
    if (!w || !h || v.readyState < 2) {
      await new Promise((r) => setTimeout(r, 100));
      return null;
    }
    this.frames++;
    // most frames: the central square (where the guide is); every third frame: the whole frame
    const whole = this.frames % 3 === 0;
    const side = Math.min(w, h);
    const sx = whole ? 0 : Math.floor((w - side) / 2);
    const sy = whole ? 0 : Math.floor((h - side) / 2);
    const sw = whole ? w : side;
    const sh = whole ? h : side;
    let bitmap: ImageBitmap;
    try {
      bitmap = await createImageBitmap(v, sx, sy, sw, sh);
    } catch {
      return null;
    }
    if (!this.running) {
      bitmap.close();
      return null;
    }
    return this.decoder.scan(bitmap, 'frame', 1500);
  }

  async toggleTorch(): Promise<boolean> {
    if (!this.track) return false;
    this.torchOn = !this.torchOn;
    await this.track.applyConstraints({ advanced: [{ torch: this.torchOn } as MediaTrackConstraintSet] }).catch(() => {
      this.torchOn = false;
    });
    return this.torchOn;
  }

  async toggleZoom(): Promise<boolean> {
    if (!this.track) return false;
    const caps = (this.track.getCapabilities?.() ?? {}) as TorchCapabilities;
    if (!caps.zoom) return false;
    this.zoomed = !this.zoomed;
    const value = this.zoomed ? Math.min(2, caps.zoom.max) : Math.max(1, caps.zoom.min);
    await this.track.applyConstraints({ advanced: [{ zoom: value } as MediaTrackConstraintSet] }).catch(() => {
      this.zoomed = false;
    });
    return this.zoomed;
  }

  async switchCamera(): Promise<void> {
    if (this.devices.length < 2) return;
    const currentId = this.track?.getSettings().deviceId;
    const current = this.devices.findIndex((d) => d.deviceId === currentId);
    this.deviceIndex = ((current >= 0 ? current : this.deviceIndex) + 1) % this.devices.length;
    this.closeStream();
    await this.open(this.devices[this.deviceIndex].deviceId);
  }

  private closeStream(): void {
    if (this.stream) for (const t of this.stream.getTracks()) t.stop();
    this.stream = null;
    this.track = null;
    this.ui.video.srcObject = null;
  }

  stop(): void {
    this.stopped = true;
    this.running = false;
    if (this.hintTimer) clearInterval(this.hintTimer);
    this.hintTimer = null;
    this.closeStream();
  }

  get active(): boolean {
    return this.running;
  }
}
