// See https://svelte.dev/docs/kit/types#app.d.ts
declare global {
	namespace App {
		/** Conta logada, como a API devolve em /v1/conta/eu. */
		interface Usuario {
			email: string;
			nome: string;
			papel: 'dono' | 'membro';
			totp_ativo: boolean;
			precisa_ativar_2fa: boolean;
			preferencias: { missao?: 'low' | 'medium' | 'high' };
			criado_em: string;
		}
		interface Locals {
			usuario: Usuario | null;
			token: string | null;
		}
		// interface Error {}
		// interface PageData {}
		// interface PageState {}
		// interface Platform {}
	}
}

export {};
