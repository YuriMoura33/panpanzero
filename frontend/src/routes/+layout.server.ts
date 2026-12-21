import type { LayoutServerLoad } from './$types';

// Só o necessário para o cabeçalho: nome e papel de quem está logado.
export const load: LayoutServerLoad = ({ locals }) => ({
	conta: locals.usuario ? { nome: locals.usuario.nome, papel: locals.usuario.papel } : null
});
