import{$ as Ks,A as Fs,B as Bs,C as ft,D as Oe,E as Is,F as kt,G as Gs,H as Ns,I as Qt,J as Ds,K as jt,L as Us,M as Ls,N as be,O as Y,P as Os,Q as Xt,R as Vs,S as Ws,T as qt,U as ks,V as Qs,W as js,X as Xs,Y as qs,Z as Ys,_ as $s,a as Ms,aa as Zs,b as bs,c as V,d as ws,e as ys,f as Rs,g as ut,h as Ss,i as Cs,j as _s,k as de,l as Ps,m as W,n as k,o as Hs,p as me,q as zs,r as Te,s as ie,t as As,u as ce,v as Ee,w as ct,x as ht,y as Me,z as q}from"./chunk-NLHT7CLC.js";import{k as Js,m as ei,n as ti}from"./chunk-FI5XFSOK.js";import{d as w,e as ue,g as lt}from"./chunk-HEGAL54D.js";var _e={name:"CopyShader",uniforms:{tDiffuse:{value:null},opacity:{value:1}},vertexShader:`

		varying vec2 vUv;

		void main() {

			vUv = uv;
			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		uniform float opacity;

		uniform sampler2D tDiffuse;

		varying vec2 vUv;

		void main() {

			vec4 texel = texture2D( tDiffuse, vUv );
			gl_FragColor = opacity * texel;


		}`};var $=class{constructor(){this.isPass=!0,this.enabled=!0,this.needsSwap=!0,this.clear=!1,this.renderToScreen=!1}setSize(){}render(){console.error("THREE.Pass: .render() must be implemented in derived pass.")}dispose(){}},Pi=new ks(-1,1,1,-1,0,1),Yt=class extends Ee{constructor(){super(),this.setAttribute("position",new ce([-1,3,0,-1,-1,0,3,-1,0],3)),this.setAttribute("uv",new ce([0,2,0,0,2,0],2))}},Hi=new Yt,ge=class{constructor(e){this._mesh=new q(Hi,e)}dispose(){this._mesh.geometry.dispose()}render(e){e.render(this._mesh,Pi)}get material(){return this._mesh.material}set material(e){this._mesh.material=e}};var pt=class extends ${constructor(e,c="tDiffuse"){super(),this.textureID=c,this.uniforms=null,this.material=null,e instanceof Y?(this.uniforms=e.uniforms,this.material=e):e&&(this.uniforms=be.clone(e.uniforms),this.material=new Y({name:e.name!==void 0?e.name:"unspecified",defines:Object.assign({},e.defines),uniforms:this.uniforms,vertexShader:e.vertexShader,fragmentShader:e.fragmentShader})),this._fsQuad=new ge(this.material)}render(e,c,h){this.uniforms[this.textureID]&&(this.uniforms[this.textureID].value=h.texture),this._fsQuad.material=this.material,this.renderToScreen?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(c),this.clear&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),this._fsQuad.render(e))}dispose(){this.material.dispose(),this._fsQuad.dispose()}};var Ve=class extends ${constructor(e,c){super(),this.scene=e,this.camera=c,this.clear=!0,this.needsSwap=!1,this.inverse=!1}render(e,c,h){let p=e.getContext(),u=e.state;u.buffers.color.setMask(!1),u.buffers.depth.setMask(!1),u.buffers.color.setLocked(!0),u.buffers.depth.setLocked(!0);let n,v;this.inverse?(n=0,v=1):(n=1,v=0),u.buffers.stencil.setTest(!0),u.buffers.stencil.setOp(p.REPLACE,p.REPLACE,p.REPLACE),u.buffers.stencil.setFunc(p.ALWAYS,n,4294967295),u.buffers.stencil.setClear(v),u.buffers.stencil.setLocked(!0),e.setRenderTarget(h),this.clear&&e.clear(),e.render(this.scene,this.camera),e.setRenderTarget(c),this.clear&&e.clear(),e.render(this.scene,this.camera),u.buffers.color.setLocked(!1),u.buffers.depth.setLocked(!1),u.buffers.color.setMask(!0),u.buffers.depth.setMask(!0),u.buffers.stencil.setLocked(!1),u.buffers.stencil.setFunc(p.EQUAL,1,4294967295),u.buffers.stencil.setOp(p.KEEP,p.KEEP,p.KEEP),u.buffers.stencil.setLocked(!0)}},dt=class extends ${constructor(){super(),this.needsSwap=!1}render(e){e.state.buffers.stencil.setLocked(!1),e.state.buffers.stencil.setTest(!1)}};var mt=class{constructor(e,c){if(this.renderer=e,this._pixelRatio=e.getPixelRatio(),c===void 0){let h=e.getSize(new W);this._width=h.width,this._height=h.height,c=new me(this._width*this._pixelRatio,this._height*this._pixelRatio,{type:de}),c.texture.name="EffectComposer.rt1"}else this._width=c.width,this._height=c.height;this.renderTarget1=c,this.renderTarget2=c.clone(),this.renderTarget2.texture.name="EffectComposer.rt2",this.writeBuffer=this.renderTarget1,this.readBuffer=this.renderTarget2,this.renderToScreen=!0,this.passes=[],this.copyPass=new pt(_e),this.copyPass.material.blending=bs,this.timer=new Xs}swapBuffers(){let e=this.readBuffer;this.readBuffer=this.writeBuffer,this.writeBuffer=e}addPass(e){this.passes.push(e),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}insertPass(e,c){this.passes.splice(c,0,e),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}removePass(e){let c=this.passes.indexOf(e);c!==-1&&this.passes.splice(c,1)}isLastEnabledPass(e){for(let c=e+1;c<this.passes.length;c++)if(this.passes[c].enabled)return!1;return!0}render(e){this.timer.update(),e===void 0&&(e=this.timer.getDelta());let c=this.renderer.getRenderTarget(),h=!1;for(let p=0,u=this.passes.length;p<u;p++){let n=this.passes[p];if(n.enabled!==!1){if(n.renderToScreen=this.renderToScreen&&this.isLastEnabledPass(p),n.render(this.renderer,this.writeBuffer,this.readBuffer,e,h),n.needsSwap){if(h){let v=this.renderer.getContext(),g=this.renderer.state.buffers.stencil;g.setFunc(v.NOTEQUAL,1,4294967295),this.copyPass.render(this.renderer,this.writeBuffer,this.readBuffer,e),g.setFunc(v.EQUAL,1,4294967295)}this.swapBuffers()}Ve!==void 0&&(n instanceof Ve?h=!0:n instanceof dt&&(h=!1))}}this.renderer.setRenderTarget(c)}reset(e){if(e===void 0){let c=this.renderer.getSize(new W);this._pixelRatio=this.renderer.getPixelRatio(),this._width=c.width,this._height=c.height,e=this.renderTarget1.clone(),e.setSize(this._width*this._pixelRatio,this._height*this._pixelRatio)}this.renderTarget1.dispose(),this.renderTarget2.dispose(),this.renderTarget1=e,this.renderTarget2=e.clone(),this.writeBuffer=this.renderTarget1,this.readBuffer=this.renderTarget2}setSize(e,c){this._width=e,this._height=c;let h=this._width*this._pixelRatio,p=this._height*this._pixelRatio;this.renderTarget1.setSize(h,p),this.renderTarget2.setSize(h,p);for(let u=0;u<this.passes.length;u++)this.passes[u].setSize(h,p)}setPixelRatio(e){this._pixelRatio=e,this.setSize(this._width,this._height)}dispose(){this.renderTarget1.dispose(),this.renderTarget2.dispose(),this.copyPass.dispose()}};var gt=class extends ${constructor(e,c,h=null,p=null,u=null){super(),this.scene=e,this.camera=c,this.overrideMaterial=h,this.clearColor=p,this.clearAlpha=u,this.clear=!0,this.clearDepth=!1,this.needsSwap=!1,this.isRenderPass=!0,this._oldClearColor=new ie}render(e,c,h){let p=e.autoClear;e.autoClear=!1;let u,n;this.overrideMaterial!==null&&(n=this.scene.overrideMaterial,this.scene.overrideMaterial=this.overrideMaterial),this.clearColor!==null&&(e.getClearColor(this._oldClearColor),e.setClearColor(this.clearColor,e.getClearAlpha())),this.clearAlpha!==null&&(u=e.getClearAlpha(),e.setClearAlpha(this.clearAlpha)),this.clearDepth==!0&&e.clearDepth(),e.setRenderTarget(this.renderToScreen?null:h),this.clear===!0&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),e.render(this.scene,this.camera),this.clearColor!==null&&e.setClearColor(this._oldClearColor),this.clearAlpha!==null&&e.setClearAlpha(u),this.overrideMaterial!==null&&(this.scene.overrideMaterial=n),e.autoClear=p}};var si={name:"LuminosityHighPassShader",uniforms:{tDiffuse:{value:null},luminosityThreshold:{value:1},smoothWidth:{value:1},defaultColor:{value:new ie(0)},defaultOpacity:{value:0}},vertexShader:`

		varying vec2 vUv;

		void main() {

			vUv = uv;

			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		uniform sampler2D tDiffuse;
		uniform vec3 defaultColor;
		uniform float defaultOpacity;
		uniform float luminosityThreshold;
		uniform float smoothWidth;

		varying vec2 vUv;

		void main() {

			vec4 texel = texture2D( tDiffuse, vUv );

			float v = luminance( texel.xyz );

			vec4 outputColor = vec4( defaultColor.rgb, defaultOpacity );

			float alpha = smoothstep( luminosityThreshold, luminosityThreshold + smoothWidth, v );

			gl_FragColor = mix( outputColor, texel, alpha );

		}`};var Pe=class m extends ${constructor(e,c=1,h,p){super(),this.strength=c,this.radius=h,this.threshold=p,this.resolution=e!==void 0?new W(e.x,e.y):new W(256,256),this.clearColor=new ie(0,0,0),this.needsSwap=!1,this.renderTargetsHorizontal=[],this.renderTargetsVertical=[],this.nMips=5;let u=Math.round(this.resolution.x/2),n=Math.round(this.resolution.y/2);this.renderTargetBright=new me(u,n,{type:de,depthBuffer:!1}),this.renderTargetBright.texture.name="UnrealBloomPass.bright",this.renderTargetBright.texture.generateMipmaps=!1;for(let F=0;F<this.nMips;F++){let M=new me(u,n,{type:de,depthBuffer:!1});M.texture.name="UnrealBloomPass.h"+F,M.texture.generateMipmaps=!1,this.renderTargetsHorizontal.push(M);let He=new me(u,n,{type:de,depthBuffer:!1});He.texture.name="UnrealBloomPass.v"+F,He.texture.generateMipmaps=!1,this.renderTargetsVertical.push(He),u=Math.round(u/2),n=Math.round(n/2)}let v=si;this.highPassUniforms=be.clone(v.uniforms),this.highPassUniforms.luminosityThreshold.value=p,this.highPassUniforms.smoothWidth.value=.01,this.materialHighPassFilter=new Y({uniforms:this.highPassUniforms,vertexShader:v.vertexShader,fragmentShader:v.fragmentShader}),this.separableBlurMaterials=[];let g=[6,10,14,18,22];u=Math.round(this.resolution.x/2),n=Math.round(this.resolution.y/2);for(let F=0;F<this.nMips;F++)this.separableBlurMaterials.push(this._getSeparableBlurMaterial(g[F])),this.separableBlurMaterials[F].uniforms.invSize.value=new W(1/u,1/n),u=Math.round(u/2),n=Math.round(n/2);this.compositeMaterial=this._getCompositeMaterial(this.nMips),this.compositeMaterial.uniforms.blurTexture1.value=this.renderTargetsVertical[0].texture,this.compositeMaterial.uniforms.blurTexture2.value=this.renderTargetsVertical[1].texture,this.compositeMaterial.uniforms.blurTexture3.value=this.renderTargetsVertical[2].texture,this.compositeMaterial.uniforms.blurTexture4.value=this.renderTargetsVertical[3].texture,this.compositeMaterial.uniforms.blurTexture5.value=this.renderTargetsVertical[4].texture,this.compositeMaterial.uniforms.bloomStrength.value=c,this.compositeMaterial.uniforms.bloomRadius.value=.1;let Z=[1,.8,.6,.4,.2];this.compositeMaterial.uniforms.bloomFactors.value=Z,this.bloomTintColors=[new k(1,1,1),new k(1,1,1),new k(1,1,1),new k(1,1,1),new k(1,1,1)],this.compositeMaterial.uniforms.bloomTintColors.value=this.bloomTintColors,this.copyUniforms=be.clone(_e.uniforms),this.blendMaterial=new Y({uniforms:this.copyUniforms,vertexShader:_e.vertexShader,fragmentShader:_e.fragmentShader,premultipliedAlpha:!0,blending:V,depthTest:!1,depthWrite:!1,transparent:!0}),this._oldClearColor=new ie,this._oldClearAlpha=1,this._basic=new Me,this._fsQuad=new ge(null)}dispose(){for(let e=0;e<this.renderTargetsHorizontal.length;e++)this.renderTargetsHorizontal[e].dispose();for(let e=0;e<this.renderTargetsVertical.length;e++)this.renderTargetsVertical[e].dispose();this.renderTargetBright.dispose();for(let e=0;e<this.separableBlurMaterials.length;e++)this.separableBlurMaterials[e].dispose();this.compositeMaterial.dispose(),this.blendMaterial.dispose(),this._basic.dispose(),this._fsQuad.dispose()}setSize(e,c){let h=Math.round(e/2),p=Math.round(c/2);this.renderTargetBright.setSize(h,p);for(let u=0;u<this.nMips;u++)this.renderTargetsHorizontal[u].setSize(h,p),this.renderTargetsVertical[u].setSize(h,p),this.separableBlurMaterials[u].uniforms.invSize.value=new W(1/h,1/p),h=Math.round(h/2),p=Math.round(p/2)}render(e,c,h,p,u){e.getClearColor(this._oldClearColor),this._oldClearAlpha=e.getClearAlpha();let n=e.autoClear;e.autoClear=!1,e.setClearColor(this.clearColor,0),u&&e.state.buffers.stencil.setTest(!1),this.renderToScreen&&(this._fsQuad.material=this._basic,this._basic.map=h.texture,e.setRenderTarget(null),e.clear(),this._fsQuad.render(e)),this.highPassUniforms.tDiffuse.value=h.texture,this.highPassUniforms.luminosityThreshold.value=this.threshold,this._fsQuad.material=this.materialHighPassFilter,e.setRenderTarget(this.renderTargetBright),e.clear(),this._fsQuad.render(e);let v=this.renderTargetBright;for(let g=0;g<this.nMips;g++)this._fsQuad.material=this.separableBlurMaterials[g],this.separableBlurMaterials[g].uniforms.colorTexture.value=v.texture,this.separableBlurMaterials[g].uniforms.direction.value=m.BlurDirectionX,e.setRenderTarget(this.renderTargetsHorizontal[g]),e.clear(),this._fsQuad.render(e),this.separableBlurMaterials[g].uniforms.colorTexture.value=this.renderTargetsHorizontal[g].texture,this.separableBlurMaterials[g].uniforms.direction.value=m.BlurDirectionY,e.setRenderTarget(this.renderTargetsVertical[g]),e.clear(),this._fsQuad.render(e),v=this.renderTargetsVertical[g];this._fsQuad.material=this.compositeMaterial,this.compositeMaterial.uniforms.bloomStrength.value=this.strength,this.compositeMaterial.uniforms.bloomRadius.value=this.radius,this.compositeMaterial.uniforms.bloomTintColors.value=this.bloomTintColors,e.setRenderTarget(this.renderTargetsHorizontal[0]),e.clear(),this._fsQuad.render(e),this._fsQuad.material=this.blendMaterial,this.copyUniforms.tDiffuse.value=this.renderTargetsHorizontal[0].texture,u&&e.state.buffers.stencil.setTest(!0),this.renderToScreen?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(h),this._fsQuad.render(e)),e.setClearColor(this._oldClearColor,this._oldClearAlpha),e.autoClear=n}_getSeparableBlurMaterial(e){let c=[],h=e/3;for(let n=0;n<e;n++)c.push(.39894*Math.exp(-.5*n*n/(h*h))/h);let p=[],u=[];for(let n=1;n<e;n+=2){let v=c[n],g=n+1<e?c[n+1]:0,Z=v+g;p.push((n*v+(n+1)*g)/Z),u.push(Z)}return new Y({defines:{KERNEL_PAIRS:p.length},uniforms:{colorTexture:{value:null},invSize:{value:new W(.5,.5)},direction:{value:new W(.5,.5)},centerWeight:{value:c[0]},gaussianOffsets:{value:p},gaussianWeights:{value:u}},vertexShader:`

				varying vec2 vUv;

				void main() {

					vUv = uv;
					gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

				}`,fragmentShader:`

				#include <common>

				varying vec2 vUv;

				uniform sampler2D colorTexture;
				uniform vec2 invSize;
				uniform vec2 direction;
				uniform float centerWeight;
				uniform float gaussianOffsets[KERNEL_PAIRS];
				uniform float gaussianWeights[KERNEL_PAIRS];

				void main() {

					vec3 diffuseSum = texture2D( colorTexture, vUv ).rgb * centerWeight;

					for ( int i = 0; i < KERNEL_PAIRS; i ++ ) {

						vec2 uvOffset = direction * invSize * gaussianOffsets[ i ];
						vec3 sample1 = texture2D( colorTexture, vUv + uvOffset ).rgb;
						vec3 sample2 = texture2D( colorTexture, vUv - uvOffset ).rgb;
						diffuseSum += ( sample1 + sample2 ) * gaussianWeights[ i ];

					}

					gl_FragColor = vec4( diffuseSum, 1.0 );

				}`})}_getCompositeMaterial(e){return new Y({defines:{NUM_MIPS:e},uniforms:{blurTexture1:{value:null},blurTexture2:{value:null},blurTexture3:{value:null},blurTexture4:{value:null},blurTexture5:{value:null},bloomStrength:{value:1},bloomFactors:{value:null},bloomTintColors:{value:null},bloomRadius:{value:0}},vertexShader:`

				varying vec2 vUv;

				void main() {

					vUv = uv;
					gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

				}`,fragmentShader:`

				varying vec2 vUv;

				uniform sampler2D blurTexture1;
				uniform sampler2D blurTexture2;
				uniform sampler2D blurTexture3;
				uniform sampler2D blurTexture4;
				uniform sampler2D blurTexture5;
				uniform float bloomStrength;
				uniform float bloomRadius;
				uniform float bloomFactors[NUM_MIPS];
				uniform vec3 bloomTintColors[NUM_MIPS];

				float lerpBloomFactor( const in float factor ) {

					float mirrorFactor = 1.2 - factor;
					return mix( factor, mirrorFactor, bloomRadius );

				}

				void main() {

					// 3.0 for backwards compatibility with previous alpha-based intensity
					vec3 bloom = 3.0 * bloomStrength * (
						lerpBloomFactor( bloomFactors[ 0 ] ) * bloomTintColors[ 0 ] * texture2D( blurTexture1, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 1 ] ) * bloomTintColors[ 1 ] * texture2D( blurTexture2, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 2 ] ) * bloomTintColors[ 2 ] * texture2D( blurTexture3, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 3 ] ) * bloomTintColors[ 3 ] * texture2D( blurTexture4, vUv ).rgb +
						lerpBloomFactor( bloomFactors[ 4 ] ) * bloomTintColors[ 4 ] * texture2D( blurTexture5, vUv ).rgb
					);

					float bloomAlpha = max( bloom.r, max( bloom.g, bloom.b ) );
					gl_FragColor = vec4( bloom, bloomAlpha );

				}`})}};Pe.BlurDirectionX=new W(1,0);Pe.BlurDirectionY=new W(0,1);var We={name:"OutputShader",uniforms:{tDiffuse:{value:null},toneMappingExposure:{value:1}},vertexShader:`
		precision highp float;

		uniform mat4 modelViewMatrix;
		uniform mat4 projectionMatrix;

		attribute vec3 position;
		attribute vec2 uv;

		varying vec2 vUv;

		void main() {

			vUv = uv;
			gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );

		}`,fragmentShader:`

		precision highp float;

		uniform sampler2D tDiffuse;

		#include <tonemapping_pars_fragment>
		#include <colorspace_pars_fragment>

		varying vec2 vUv;

		void main() {

			gl_FragColor = texture2D( tDiffuse, vUv );

			// tone mapping

			#ifdef LINEAR_TONE_MAPPING

				gl_FragColor.rgb = LinearToneMapping( gl_FragColor.rgb );

			#elif defined( REINHARD_TONE_MAPPING )

				gl_FragColor.rgb = ReinhardToneMapping( gl_FragColor.rgb );

			#elif defined( CINEON_TONE_MAPPING )

				gl_FragColor.rgb = CineonToneMapping( gl_FragColor.rgb );

			#elif defined( ACES_FILMIC_TONE_MAPPING )

				gl_FragColor.rgb = ACESFilmicToneMapping( gl_FragColor.rgb );

			#elif defined( AGX_TONE_MAPPING )

				gl_FragColor.rgb = AgXToneMapping( gl_FragColor.rgb );

			#elif defined( NEUTRAL_TONE_MAPPING )

				gl_FragColor.rgb = NeutralToneMapping( gl_FragColor.rgb );

			#elif defined( CUSTOM_TONE_MAPPING )

				gl_FragColor.rgb = CustomToneMapping( gl_FragColor.rgb );

			#endif

			// color space

			#ifdef SRGB_TRANSFER

				gl_FragColor = sRGBTransferOETF( gl_FragColor );

			#endif

		}`};var vt=class extends ${constructor(){super(),this.isOutputPass=!0,this.uniforms=be.clone(We.uniforms),this.material=new Os({name:We.name,uniforms:this.uniforms,vertexShader:We.vertexShader,fragmentShader:We.fragmentShader}),this._fsQuad=new ge(this.material),this._outputColorSpace=null,this._toneMapping=null}render(e,c,h){this.uniforms.tDiffuse.value=h.texture,this.uniforms.toneMappingExposure.value=e.toneMappingExposure,(this._outputColorSpace!==e.outputColorSpace||this._toneMapping!==e.toneMapping)&&(this._outputColorSpace=e.outputColorSpace,this._toneMapping=e.toneMapping,this.material.defines={},Hs.getTransfer(this._outputColorSpace)===Ps&&(this.material.defines.SRGB_TRANSFER=""),this._toneMapping===ws?this.material.defines.LINEAR_TONE_MAPPING="":this._toneMapping===ys?this.material.defines.REINHARD_TONE_MAPPING="":this._toneMapping===Rs?this.material.defines.CINEON_TONE_MAPPING="":this._toneMapping===ut?this.material.defines.ACES_FILMIC_TONE_MAPPING="":this._toneMapping===Cs?this.material.defines.AGX_TONE_MAPPING="":this._toneMapping===_s?this.material.defines.NEUTRAL_TONE_MAPPING="":this._toneMapping===Ss&&(this.material.defines.CUSTOM_TONE_MAPPING=""),this.material.needsUpdate=!0),this.renderToScreen===!0?(e.setRenderTarget(null),this._fsQuad.render(e)):(e.setRenderTarget(c),this.clear&&e.clear(e.autoClearColor,e.autoClearDepth,e.autoClearStencil),this._fsQuad.render(e))}dispose(){this.material.dispose(),this._fsQuad.dispose()}};var ii=m=>(m=w(m),m*m*m*(m*(m*6-15)+10)),xt=m=>1-Math.pow(1-w(m),3),Tt=m=>{m=w(m);let e=1.9;return 1+(e+1)*Math.pow(m-1,3)+e*Math.pow(m-1,2)},ve=(m,e=0,c=0)=>{let h=Math.sin(m*127.1+e*311.7+c*74.7)*43758.5453;return h-Math.floor(h)},ee=m=>new ie(m),ai=[[118,3.4],[52,3.4],[190,3.4],[262,3.4],[334,3.4],[222,5.6],[20,5.6],[152,5.6],[300,5.6],[84,5.6],[356,7],[190,7],[122,7],[262,7],[48,7.4],[226,7.4],[312,7.4],[160,8.6],[20,8.8],[88,8.8],[244,8.8],[286,8.8],[334,8.8],[204,8.8],[64,9.6],[138,9.6],[180,9.8],[270,9.9],[0,9.9],[110,10]],zi=ai.length,Ai=6,re=.72,ke=.9,ri=1352,oi=856;function xr({canvas:m,els:e,tier:c,reduced:h,manual:p,onTag:u}){let n=c!=="full",v=ri,g=oi,Z=1,F=new Ys({canvas:m,antialias:!n,preserveDrawingBuffer:p,powerPreference:"high-performance"});F.toneMapping=ut,F.toneMappingExposure=1.1;let M=new As;M.background=ee(592650);let He=new qs(F);M.environment=He.fromScene(new $s,.04).texture,M.environmentIntensity=.55;let oe=new Ws(34,v/g,.1,120),te=null,ze=null,$t=null;n||($t=new me(v,g,{type:de,samples:4}),te=new mt(F,$t),te.addPass(new gt(M,oe)),ze=new Pe(new W(v,g),.42,.55,.32),te.addPass(ze),te.addPass(new vt));let we=(()=>{let t=document.createElement("canvas");t.width=t.height=128;let r=t.getContext("2d"),l=r.createRadialGradient(64,64,0,64,64,64);return l.addColorStop(0,"rgba(255,255,255,1)"),l.addColorStop(.25,"rgba(255,255,255,.5)"),l.addColorStop(1,"rgba(255,255,255,0)"),r.fillStyle=l,r.fillRect(0,0,128,128),new Is(t)})(),ae=ee(7268256),Et=ee(10935295),Qe=ee(16733509),ni=ee(16764774),li=ee(16777215),Mt=(t,r,l)=>{let a=Math.hypot(t,r);return .13*Math.sin(a*1.15-l*1.1)*w(a/2.5)+.07*Math.sin(t*.55+l*.6)*Math.cos(r*.45-l*.5)},ne={uT:{value:0},uWaveT:{value:0},uReveal:{value:30},uFreezeR:{value:0},uIce:{value:1},uDim:{value:1},uPx:{value:2.2},uFC:{value:new k}},ui=`uniform float uT,uWaveT,uReveal,uFreezeR,uIce,uDim,uPx;uniform vec3 uFC;attribute float aB;varying float vA;varying vec3 vC;
float dy(vec2 p,float t){float r=length(p);return .13*sin(r*1.15-t*1.1)*clamp(r/2.5,0.,1.)+.07*sin(p.x*.55+t*.6)*cos(p.y*.45-t*.5);}
void main(){vec3 p=position;float r=length(p.xz);p.y+=dy(p.xz,uWaveT);
float d=distance(p.xz,uFC.xz);float ice=uFreezeR>0.01?smoothstep(uFreezeR,uFreezeR-1.4,d)*uIce:0.;
float front=uFreezeR>0.01?exp(-pow(d-uFreezeR,2.)*1.2)*smoothstep(24.,10.,uFreezeR):0.;
float sonar=exp(-pow(r-mod(uT*1.35,15.),2.)*1.6)*(1.-ice);
vec3 g=vec3(.05,.30,.16),gi=vec3(.30,.80,.50),ic=vec3(.20,.38,.60),w=vec3(.9,.97,1.);
vC=mix(g*(.45+aB*1.5)+gi*sonar*.8,ic*(.4+aB*1.2),ice)+w*front*1.6;
float fade=1.-smoothstep(3.,11.,r);
vA=(.12+.88*fade)*(1.-smoothstep(uReveal-3.,uReveal,r))*uDim;
vec4 mv=modelViewMatrix*vec4(p,1.);gl_Position=projectionMatrix*mv;gl_PointSize=uPx*(1.+aB*1.5+sonar*2.+front*3.)*(14./-mv.z);}`,Kt=t=>`varying float vA;varying vec3 vC;void main(){${t?"float d=length(gl_PointCoord-.5);if(d>.5)discard;float m=smoothstep(.5,.1,d);":"float m=1.;"}gl_FragColor=vec4(vC*vA*m,1.);}`;{let f=[],A=[],i=[],b=[],d=(P,x)=>{let R=1.2+P*.8,S=x/30*Math.PI*2;return[Math.cos(S)*R,0,Math.sin(S)*R]};for(let P=0;P<30;P++){for(let x=-1;x<12;x++){let R=x<0?[0,0,0]:d(x,P),S=d(x+1,P);for(let I=0;I<2;I++)f.push(ue(R[0],S[0],I/2),0,ue(R[2],S[2],I/2),ue(R[0],S[0],(I+1)/2),0,ue(R[2],S[2],(I+1)/2)),A.push(.25,.25)}for(let x=0;x<13;x++){let R=d(x,P),S=d(x,P+1),I=[(R[0]+S[0])/2*.972,0,(R[2]+S[2])/2*.972],H=x%3===0?.55:.12;f.push(...R,...I,...I,...S),A.push(H,H,H,H),i.push(...R),b.push(x%3===0?.9:.25)}}let E=(P,x)=>{let R=new Ee;return R.setAttribute("position",new ce(P,3)),R.setAttribute("aB",new ce(x,1)),R},O={uniforms:ne,vertexShader:ui,transparent:!0,depthWrite:!1,blending:V};M.add(new Bs(E(f,A),new Y({...O,fragmentShader:Kt(0)}))),M.add(new Oe(E(i,b),new Y({...O,fragmentShader:Kt(1)})))}let he=new Te;he.position.set(0,1.15,0),M.add(he);let Zt="varying vec3 vN,vV;void main(){vN=normalize(normalMatrix*normal);vec4 mv=modelViewMatrix*vec4(position,1.);vV=normalize(-mv.xyz);gl_Position=projectionMatrix*mv;}",Jt="uniform vec3 uC;uniform float uI,uP,uB;varying vec3 vN,vV;void main(){float f=pow(1.-abs(dot(normalize(vN),normalize(vV))),uP);gl_FragColor=vec4(uC*(uB+f*uI),1.);}",es=new Y({uniforms:{uC:{value:ae.clone()},uI:{value:n?2.4:1.5},uP:{value:n?1.9:2.4},uB:{value:n?.1:.04}},vertexShader:Zt,fragmentShader:Jt});he.add(new q(new Qt(.62,n?3:5),es));let bt=new Me({color:ae.clone(),transparent:!0,opacity:.8,blending:V,depthWrite:!1}),wt=[1,1.28,1.5].map((t,r)=>{let l=new q(new Us(t,r===2?.006:.012,8,n?72:120,r===2?Math.PI*1.4:Math.PI*2),bt);return he.add(l),l}),je=new ht(new ct({map:we,color:ae,blending:V,depthWrite:!1,transparent:!0,opacity:.3}));je.scale.setScalar(4),he.add(je);let ts=new q(new kt(.008,.008,1.15,6),bt);ts.position.y=-.58,he.add(ts);let yt=new Te;M.add(yt);let Xe=new Te;M.add(Xe);let ss=new Ds(.2,0);ss.scale(1,1.45,1);let is=new jt(.34,.37,48);is.rotateX(-Math.PI/2);let rs=new jt(.52,.53,48);rs.rotateX(-Math.PI/2);let ci=new kt(.006,.006,re,5),os=new Me({color:ae.clone().multiplyScalar(.4),transparent:!0,opacity:.9,blending:V,depthWrite:!1}),Rt=new ft({map:we,size:.26,color:ee(13631472),transparent:!0,blending:V,depthWrite:!1}),Q=[],Ae=[],fe=null,St=null,as=null,Fe=t=>{let[r,l]=ai[t],a=r*Math.PI/180;return{a:r,r:l,x:Math.cos(a)*l,z:Math.sin(a)*l}};function hi(t){t=(t||[]).slice(0,zi);let r=t.map(i=>i.id+""+i.label+""+i.icon).join("");if(r===St){t.forEach((i,b)=>{Q[b].health=i.health,Q[b].el.dataset.health=i.health||"ok"});return}let l=St===null?null:new Set(Q.map(i=>i.id));St=r;for(let i of Q)i.mat.dispose(),i.hm.dispose(),i.sp.material.dispose(),i.el.remove();yt.clear();for(let i of Xe.children)i.geometry.dispose();Xe.clear(),fe&&(M.remove(fe),fe.geometry.dispose()),Q=t.map((i,b)=>{let d={...i,...Fe(b),i:b,home:b<Ai,born:l&&!l.has(i.id)?_:null},E=new Te;E.position.set(d.x,0,d.z);let O=new Xt({color:793106,emissive:ae.clone(),emissiveIntensity:.9,flatShading:!0,roughness:.25,metalness:.3}),P=new q(ss,O);P.position.y=re,E.add(P);let x=new Me({color:ae.clone(),transparent:!0,opacity:.55,blending:V,depthWrite:!1,side:Ms}),R=new q(is,x);E.add(R);let S=new q(rs,x);E.add(S);let I=new q(ci,x);I.position.y=re/2,E.add(I);let H=new ht(new ct({map:we,color:ae.clone(),blending:V,depthWrite:!1,transparent:!0,opacity:.3}));H.scale.setScalar(1.3),H.position.y=re,E.add(H),yt.add(E);let it=lt("button.btag",{type:"button",tabindex:"-1",data:{bait:i.id,health:i.health||"ok"},on:{click:()=>u&&u(i.id)}},Js(i.icon,ti(i.icon)),lt("span.bt-l",i.label),lt("u"));return e.tags.append(it),Object.assign(d,{g:E,gem:P,mat:O,hm:x,halo:R,halo2:S,sp:H,stem:I,el:it,shown:!1})}),Ae=[];let a=new Set,f=(i,b,d)=>{let E=new k(i.x,i.y??re,i.z),O=new k(b.x,b.y??re,b.z),P=E.clone().add(O).multiplyScalar(.5);P.y+=d;let x=new Ns(E,P,O);Xe.add(new q(new Ls(x,n?16:28,.011,5),os)),Ae.push(x)};Q.forEach((i,b)=>{i.r<4&&f({x:0,y:1.15,z:0},i,.5),Q.map((d,E)=>[Math.hypot(d.x-i.x,d.z-i.z),E]).filter(d=>d[1]!==b).sort((d,E)=>d[0]-E[0]).slice(0,2).forEach(([d,E])=>{let O=Math.min(b,E)+"-"+Math.max(b,E);a.has(O)||(a.add(O),f(i,Q[E],.35+d*.06))})});let A=new Ee;A.setAttribute("position",new ce(new Float32Array(Math.max(1,Ae.length*2)*3),3)),fe=new Oe(A,Rt),fe.frustumCulled=!1,M.add(fe),s&&zt(),Q.some(i=>i.born!==null)&&le(4),L()}let D=Zs(1.12,2.3,n?2:3);D.visible=!1,M.add(D);let ns=new qt(16726562,0,3.2);D.add(ns);let Ct=new ht(new ct({map:we,color:Qe,blending:V,depthWrite:!1,transparent:!0,opacity:.5}));Ct.scale.setScalar(1.7),D.add(Ct);let ls=22,_t=new Ee;_t.setAttribute("position",new ce(new Float32Array(ls*3),3));let qe=new Oe(_t,new ft({map:we,size:.22,color:Qe,transparent:!0,opacity:.6,blending:V,depthWrite:!1}));qe.frustumCulled=!1,qe.visible=!1,M.add(qe);let K=new Te;K.visible=!1,M.add(K);let ye=1.36,us=new Ks(ye,ye,ye,n?4:8,.13),fi=n?new Xt({color:14085375,transparent:!0,opacity:.26,roughness:.05,metalness:.1,emissive:1455178,depthWrite:!1}):new Vs({color:15135999,transmission:1,thickness:.28,roughness:.02,ior:1.31,metalness:0,attenuationColor:ee(10474751),attenuationDistance:3.5,envMapIntensity:2.4,emissive:795187,clearcoat:1,clearcoatRoughness:.03,specularIntensity:1});K.add(new q(us,fi));let pi=new Y({uniforms:{uC:{value:ee(10475263)},uI:{value:n?1.1:.8},uP:{value:3},uB:{value:0}},vertexShader:Zt,fragmentShader:Jt,transparent:!0,blending:V,depthWrite:!1});K.add(new q(us,pi));{let t=n?36:70,r=new Fs(new Qt(1,0),new Me({color:ee(15398655).multiplyScalar(1.25)}),t),l=new zs;for(let a=0;a<t;a++){let f=[0,1,2].map(i=>(ve(a,i,5)-.5)*2),A=Math.floor(ve(a,9)*3);f[A]=Math.sign(f[A]||1)*(.8+ve(a,4)*.14);{let i=(A+1)%3;f[i]=Math.sign(f[i]||1)*(.72+ve(a,7)*.22)}l.position.set(f[0]*ye*.46,f[1]*ye*.46,f[2]*ye*.46),l.scale.setScalar(.006+ve(a,8)*ve(a,3)*.022),l.rotation.set(a,a*2,a*3),l.updateMatrix(),r.setMatrixAt(a,l.matrix)}K.add(r)}let cs=new Qs(14216447,2.2);cs.position.set(-4,7,5),M.add(cs);let Ye=new qt(9425151,0,9);M.add(Ye),M.add(new js(10467496,.35));let Be=new Te;M.add(Be),Be.visible=!1;let $e=n?40:90,Pt=new Ee;Pt.setAttribute("position",new ce(new Float32Array($e*3),3));let Ht=new Oe(Pt,new ft({map:we,size:.06,color:ee(15267583),transparent:!0,opacity:.7,blending:V,depthWrite:!1}));Ht.frustumCulled=!1,Be.add(Ht);let di=[...Array($e)].map((t,r)=>{let l=1-(r+.5)/$e*2,a=Math.sqrt(1-l*l),f=r*2.39996;return[Math.cos(f)*a,l*.6+.2,Math.sin(f)*a,.5+ve(r,2)*1.6,ve(r,5)*6.283]}),_=0,pe=0,hs=0,fs=0,N={screen:"",screenT0:0,introT0:null},s=null,Ke=[],Ze=t=>new Promise(r=>{Ke.push({t,done:r})}),T=new k(Fe(0).x,ke,Fe(0).z);function mi(t){let r=[],l=i=>i*Math.PI/180,a=(i,b,d=.2)=>r.push(new k(Math.cos(l(b))*i,d,Math.sin(l(b))*i)),f=Math.max(t.r+1.4,Math.min(t.r+2.2,9.4)),A=t.a+26;for(let i=Math.max(11,f+1.2);i>=f;i-=.6)a(i,A);for(let i=A-2;i>=t.a;i-=3)a(f,i);for(let i=f-.4;i>=t.r+.5;i-=.5)a(i,t.a);return a(t.r+.25,t.a,.45),r.push(new k(t.x,re+.1,t.z)),new Gs(r,!1,"centripetal")}function zt(){let t=Q.find(l=>l.id===s.baitId)||null;s.bait=t;let r=t||Fe(0);s.a=r.a,s.r=r.r,T.set(r.x,ke,r.z),s.crawl=mi({a:r.a,r:r.r,x:r.x,z:r.z}),K.position.copy(T),Be.position.copy(T),Ye.position.set(T.x+1.4,2.2,T.z+2),e.intruder.querySelector(".in-l").textContent=s.program||"A program",ps&&ds()}function At(t){s={baitId:t.baitId||"",label:t.label||"",program:t.program||"",u:0,uA:null,fz:null,melt:null,born:_},zt()}let Je=()=>!!s&&s.fz!==null&&_>=s.fz,Ie=t=>{switch(t){case"baits":return[0,15.6,18.4,0,0,0,-186,-26,1];case"caught":return[T.x-2.6,5.4,T.z+9.4,T.x,.75,T.z,236,-70,.3];case"report":return[T.x-3.2,5.6,T.z+11.6,T.x,.75,T.z,452,-266,.24];case"history":return[0,5.5,17,0,0,0,300,240,.3];case"settings":return[0,5.5,17,0,0,0,-100,470,.2];case"trusted":return[0,6.5,18,0,0,0,-330,300,.28];case"catalog":return[0,13,21,0,0,0,0,520,.3];case"welcome":return[-2.2,8.6,17.5,0,.3,0,300,40,1];default:return[0,10.2,18,0,.3,0,-196,-20,1]}},ps=null,U={from:Ie("home"),to:Ie("home"),t0:-10,d:1},Ft=()=>{let t=ii((_-U.t0)/U.d);return U.to.map((r,l)=>ue(U.from[l],r,t))};function ds(){U.from=Ft(),U.to=Ie(N.screen),U.t0=_,U.d=Math.max(U.d,.01)}function gi(t,r={}){["home","baits","caught","report","history","settings","trusted","catalog","welcome"].includes(t)||(t="home");let l=!N.screen;if(N.screen===t&&!r.force)return;let a=t==="home"||t==="welcome";U.from=l?a?[0,15,25,0,.3,0,t==="home"?-196:300,-20,1]:Ie(t):Ft(),N.screen=t,U.to=Ie(t),U.t0=_,U.d=r.d||(l?a?3.6:.01:1.5),N.screenT0=_,ps=!0,l&&a&&!r.noIntro&&(N.introT0=_),le(U.d+3.2),L()}function Bt(t){At(t),s.u=1,s.fz=_-100,s.born=_-100,le(1),L()}function vi(t,{crawl:r=2.6,from:l=0}={}){return h?(Bt(t),Promise.resolve()):(At(t),s.u=l,s.uA={from:l,to:1,t0:_,d:r,steps:Math.max(2,Math.round(6*(1-l)))},s.fz=_+r+.12,le(r+4),Ze(s.fz+1.3))}function xi(t){h||(At(t),s.uA={from:0,to:.66,t0:_,d:2.6,steps:4},le(60))}function Ti(t){if(h||!s||s.fz!==null)return Je()||Bt(t||s||{}),Promise.resolve();if(t&&t.baitId&&t.baitId!==s.baitId){let r=s.u;s.baitId=t.baitId,s.label=t.label,s.program=t.program||s.program,zt(),s.u=r}else t&&t.program&&(s.program=t.program,e.intruder.querySelector(".in-l").textContent=s.program);return s.uA={from:s.u,to:1,t0:_,d:.9,steps:2},s.fz=_+.9+.12,le(5),Ze(s.fz+1.3)}function Ei(){return s?h||!Je()?(s=null,L(),Promise.resolve()):(s.melt=_,le(3),Ze(_+1.7).then(()=>{s&&s.melt!==null&&(s=null,(N.screen==="caught"||N.screen==="report")&&ds())})):Promise.resolve()}function Mi(){s&&(s=null,L())}let bi=()=>s&&s.fz!==null&&_<s.fz?Ze(s.fz+.15):Promise.resolve(),y=new k,se=new ie,B={};function Ge(t,r){return y.copy(t).project(oe),r.x=(y.x*.5+.5)*v,r.y=(-y.y*.5+.5)*g,r.z=y.z,r}function It(t){let r=w(t-hs,0,.25);if(hs=t,_=t,!N.screen)return;let l=t-N.screenT0,a=Je(),f=a?t-s.fz:0,A=s?t-s.born:-1,i=s&&s.melt!==null?w((t-s.melt)/1.5):0,b=a?1-i:0;pe+=r*(1-b);let d=Ft(),E=Math.sin(t*.11)*.16+Math.sin(t*.05)*.06,O=d[0]-d[3],P=d[2]-d[5],x=Math.cos(E),R=Math.sin(E);oe.position.set(d[3]+O*x-P*R,d[1]+Math.sin(t*.17)*.12,d[5]+O*R+P*x),oe.lookAt(d[3],d[4],d[5]),oe.setViewOffset(v,g,-d[6]*v/ri,-d[7]*g/oi,v,g),oe.updateMatrixWorld(),oe.updateProjectionMatrix();let S=N.introT0!==null?t-N.introT0:99;ne.uT.value=t,ne.uWaveT.value=pe,ne.uReveal.value=xt(S/2.6)*21,ne.uDim.value=d[8],ne.uFreezeR.value=a?Math.min(.6+f*11,40):0,ne.uIce.value=1-i,ne.uFC.value.set(T.x,0,T.z);let I=a?w(f/1.1)*(1-i):0,H=d[8];he.visible=H>.33;let it=Tt((S-.3)/1.1);he.scale.setScalar(Math.max(.001,it)*w((H-.32)/.2)*(1+Math.sin(t*1.6)*.03)*ue(1,.8,I)),se.copy(ae).lerp(Et,I),es.uniforms.uC.value.copy(se),bt.color.copy(se).multiplyScalar(.9*H),je.material.color.copy(se),je.material.opacity=(n?.5:.28)*H;let Se=pe;wt[0].rotation.set(1.2+Se*.5,Se*.35,0),wt[1].rotation.set(Se*.3,1+Se*.42,.4),wt[2].rotation.set(1.57,0,Se*.7),os.color.copy(se).multiplyScalar(.38*H);let rt=s&&s.fz!==null?s.fz-.12:1/0;for(let o of Q){let J=o.i,G=o.born!==null?Tt((t-o.born-.3)/.9):1,C=Math.min(G,Tt((S-.9-o.r*.14-J%5*.05)/.8)),X=Mt(o.x,o.z,pe),at=Math.hypot(o.x-T.x,o.z-T.z),nt=a?w((f*11-at)/1.4)*(1-i):0,Ue=s&&s.bait===o;o.g.scale.setScalar(Math.max(.001,C));let Le=Ue&&a?w(f/.12)*(1-i):0;o.gem.scale.setScalar(1-Le),o.gem.visible=o.sp.visible=o.stem.visible=Le<.99,o.gem.position.y=re+Math.sin(pe*1.3+J)*.05*(1-b),o.gem.rotation.y=Se*.7+J,o.halo.position.y=X,o.halo2.position.y=X;let z=(t*.5+J*.37)%1;o.halo2.scale.setScalar(1+z*1.4),se.copy(o.health==="missing"?Qe:o.health==="error"?ni:ae).lerp(Et,nt);let Ce=Ue&&t>rt-.1&&t<s.fz+.25;Ce&&se.copy(Qe).lerp(li,w((t-s.fz)*8));let xe=o.born!==null?Math.max(0,1-(t-o.born-.3)/2.4):0;o.mat.emissive.copy(se),o.mat.emissiveIntensity=.95*(.25+.75*H)*(Ce?3:1)*(o.health==="missing"?.45:1)*(1+xe*3),xe>0&&o.halo2.scale.setScalar(1+(1-xe)*4),o.hm.color.copy(se).multiplyScalar(H),o.sp.material.color.copy(se),o.sp.material.opacity=(n?.5:.28)*H}if(fe&&Ae.length){let o=fe.geometry.attributes.position;Ae.forEach((J,G)=>{for(let C=0;C<2;C++){let X=(pe*(.16+G%4*.03)+G*.37+C*.5)%1;J.getPoint(X,y),o.setXYZ(G*2+C,y.x,y.y,y.z)}}),o.needsUpdate=!0,Rt.opacity=w((S-2)/1)*H,Rt.color.set(13631472).lerp(Et,I)}D.visible=!!s,qe.visible=!!s&&!a;let Vt=e.intruder;if(s){if(s.uA){let z=s.uA,Ce=w((t-z.t0)/z.d),xe=z.steps;s.u=ue(z.from,z.to,(Math.floor(Ce*xe)+ii(w(Ce*xe%1*1.5)))/xe),Ce>=1&&(s.u=z.to,s.uA=null)}let o=a?1:s.u;s.crawl.getPoint(w(o),D.position),o<.9&&(D.position.y=Mt(D.position.x,D.position.z,pe)+.26);let J=a?w(f/.1):0;D.position.lerp(y.copy(T),J);let G=t>rt,C=a?1:ue(.62,.8,o)*(G?1.15:1);D.scale.setScalar(C*w(A*3)*(1-xt(i*1.4)));let X=a?Math.exp(-f*18):1,at=a?s.fz:t;D.rotation.set(o*9+(a?.3:0),o*14+.4,Math.sin(at*31)*.08*X);let nt=D.userData.spikes;for(let z=0;z<nt.length;z++)nt[z].scale.y=1+(a?.12*Math.sin(z*2.1):Math.sin(at*5+z*1.7)*.3);ns.intensity=(a?1.3+Math.sin(t*1.6)*.3:3)*(1-i),Ct.material.opacity=a?0:.5;let Ue=_t.attributes.position;for(let z=0;z<ls;z++)s.crawl.getPoint(w(o-z*.006),y),y.y=Mt(y.x,y.z,pe)+.2,Ue.setXYZ(z,y.x,y.y,y.z);Ue.needsUpdate=!0;let Le=a?0:w(A*3)*(1-w((t-rt-.12)*8));Le>.01&&(Ge(D.position,B),Vt.style.transform=`translate(${(B.x+22).toFixed(1)}px,${(B.y-52).toFixed(1)}px)`),Vt.style.opacity=Le.toFixed(2)}else Vt.style.opacity=0;let Wt=a?Tt(f/.2)*(1-xt(i*1.2)):0;if(K.visible=Be.visible=Wt>.001,K.visible){K.scale.setScalar(Math.max(.001,Wt)),K.rotation.y=-.13+Math.sin(t*.2)*.05,Ye.intensity=10*w(Wt);let o=Pt.attributes.position,J=xt(f/.9);for(let G=0;G<$e;G++){let C=di[G],X=.9+J*C[3]+Math.sin(t*.3+C[4])*.05;o.setXYZ(G,C[0]*X,C[1]*X+Math.sin(t*.4+C[4])*.06,C[2]*X)}o.needsUpdate=!0,Ht.material.opacity=(.25+.65*Math.exp(-f*1.2))*(1-i)}else Ye.intensity=0;ze&&(ze.strength=.42+(a?Math.exp(-f*5)*.7:0)),N.screen==="report"&&tt*.55>g||(te?te.render():F.render(M,oe)),fs++;let j=N.screen,Si=j==="caught"||j==="report",Ci=(j==="home"||j==="welcome")&&(N.introT0!==null&&S<60?S>2.4:l>.5)&&!(s&&(a?i===0&&f>.3:t>rt)),ot=j==="baits"&&l>.5;for(let o of Q){let G=s&&s.bait===o&&a&&i===0&&(j==="caught"?f>1.6:j==="home"),C=ot||Ci&&o.home||G;if(C!==o.shown&&(o.shown=C,o.el.classList.toggle("show",C),o.el.tabIndex=C&&ot?0:-1),o.el.classList.toggle("hit",!!G),o.el.classList.toggle("sel",ot&&o.id===as),!C&&!o.el.style.transform)continue;y.set(o.x,G?ke+1:re+.42,o.z),Ge(y,B);let X=w(1.12-(B.z-.97)*9,.78,1.05);o.el.style.transform=`translate(${B.x.toFixed(1)}px,${B.y.toFixed(1)}px) translate(-50%,-100%) scale(${(ot?X*.94:X).toFixed(3)})`,o.el.style.zIndex=Math.round((1-B.z)*1e4)}let Ne=e.lone,Es=!!s&&!s.bait&&a&&i===0&&!!s.label&&(j==="caught"?f>1.6:j==="home");Ne.classList.toggle("show",Es),Es&&(y.set(T.x,ke+1,T.z),Ge(y,B),Ne.style.transform=`translate(${B.x.toFixed(1)}px,${B.y.toFixed(1)}px) translate(-50%,-100%)`,Ne.dataset.l!==s.label&&(Ne.dataset.l=s.label,Ne.querySelector(".bt-l").textContent=s.label));let _i=j==="caught"&&K.visible&&f>1.6&&i===0&&e.held.dataset.on==="1";e.held.classList.toggle("show",_i),K.visible&&j==="caught"&&(Ge(y.set(T.x,.1,T.z),B),e.held.style.transform=`translate(${B.x.toFixed(1)}px,${(B.y+34).toFixed(1)}px) translateX(-50%)`);let De=e.flash;a&&f<1&&!h?(Ge(y.set(T.x,re,T.z),B),De.style.setProperty("--fx",(B.x+88).toFixed(0)+"px"),De.style.setProperty("--fy",(B.y+44).toFixed(0)+"px"),De.style.opacity=(Math.exp(-f*7)*.75).toFixed(3)):De.style.opacity!=="0"&&(De.style.opacity="0"),m.style.transform=j==="report"&&tt?`translateY(${(-tt*.55).toFixed(1)}px)`:"",document.body.classList.toggle("icy",(Si||j==="home")&&a&&i<.5),ei(t);for(let o=Ke.length-1;o>=0;o--)t>=Ke[o].t&&Ke.splice(o,1)[0].done();if(Dt.length)for(let o of Dt)o(t)}let et=0,Gt=0,Nt=0,ms=!1,Re=0,tt=0,Dt=[],le=t=>{Nt=Math.max(Nt,Re+t),st()},wi=n?20:30,yi=n?30:60,Ut=0,gs=0,Lt=0;function vs(t){if(et=0,document.hidden)return;let r=Re<Nt;if(!r&&!ms&&!document.hasFocus())return;et=requestAnimationFrame(vs);let l=1e3/(r?yi:wi),a=t-Gt;if(a<l-3)return;let f=Math.min(a,250)/1e3;Gt=t,Re+=f;let A=performance.now();It(Re),!n&&Lt<2&&(Ut+=performance.now()-A>24||a>2.2*l?1:0,++gs>=120&&(Ut>60&&(Lt++,Lt===1?(xs=1,Ot()):te=null),Ut=gs=0))}function st(){p||h||!et&&!document.hidden&&(Gt=performance.now()-16,et=requestAnimationFrame(vs))}function L(){if(!p){if(!h){st();return}L.q||(L.q=!0,requestAnimationFrame(()=>{L.q=!1,Re+=100,It(Re)}))}}document.addEventListener("visibilitychange",()=>{document.hidden||(st(),L())}),addEventListener("focus",()=>{le(.5),L()});let xs=n?1:2,Ts=1;function Ot(){Z=Math.min(xs,(n?1:devicePixelRatio||1)*Ts),F.setPixelRatio(Z),F.setSize(v,g,!1),te&&(te.setPixelRatio(Z),te.setSize(v,g),ze.setSize(v*Z,g*Z)),oe.aspect=v/g,ne.uPx.value=2.2*Z}function Ri(t,r,l){v=Math.max(200,Math.round(t)),g=Math.max(200,Math.round(r)),Ts=l,Ot(),L()}return Ot(),{setBaits:hi,go:gi,showFrozen:Bt,playCatch:vi,approach:xi,strike:Ti,melt:Ei,clearCatch:Mi,whenFrozen:bi,resize:Ri,invalidate:L,busy:le,frame:It,select(t){as=t,L()},aim(t){if(s)return;let r=Q.find(l=>l.id===t)||Fe(0);T.set(r.x,ke,r.z)},setScroll(t){tt=t,h&&L()},setKeepAwake(t){ms=t,st()},onFrame(t){Dt.push(t)},get catching(){return!!s&&!Je()},get hasCatch(){return!!s},get catchBait(){return s?s.baitId:""},get time(){return _},frames:()=>fs,light:n}}export{xr as createScene};
