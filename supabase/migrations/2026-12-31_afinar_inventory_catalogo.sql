-- ========================================================================
-- BARATUSS — Afinar lectura de inventory (catálogo)
--
-- "Inventario visible" era `using: true` (todo el mundo), para que el
-- catálogo público de la tienda funcione. Eso dejaba ver `inventory` también
-- a roles de staff que NO lo necesitan (transportista, contador, cajero,
-- vendedor, community_manager) por llamada directa a la API.
--
-- Se reemplaza por: anónimo (catálogo), clienta logueada (catálogo), y
-- bodeguero/operador/admin (panel de bodega). El costo sigue oculto: solo
-- admin/contador lo reciben (se enmascara en el panel; la tienda no lo pide).
-- ========================================================================

drop policy if exists "Inventario visible" on public.inventory;
create policy "Inventario visible" on public.inventory
  for select to authenticated, anon
  using (
    auth.uid() is null
    or public.tiene_rol('cliente')
    or public.tiene_rol('bodeguero')
    or public.tiene_rol('operador')
  );
