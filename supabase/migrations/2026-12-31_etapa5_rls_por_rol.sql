-- ========================================================================
-- BARATUSS — Etapa 5 · RLS por rol (lectura para el equipo de trabajo)
-- Fecha: 2026-12-31 · parte del plan roles/permisos
--
-- Hoy las escrituras ya son solo-admin (seguro), pero la LECTURA de varias
-- tablas es "solo admin" o "publica", así que un empleado con rol asignado
-- entra al panel y ve las secciones VACÍAS (no hay permiso de lectura) o, al
-- revés, ve de más. Esto da permiso de LECTURA por rol.
--
-- NO toca datos. NO quita políticas existentes (solo agrega). El admin sigue
-- leyendo todo (is_admin() o role='admin'); el cliente sigue viendo lo suyo.
-- ========================================================================

-- ---------- helpers ----------
-- Devuelve el rol del usuario autenticado (o null si no hay sesión).
create or replace function public.mi_rol()
returns text
language sql
security definer
set search_path = public
stable
as $$
  select role from public.profiles where id = auth.uid() limit 1;
$$;

revoke all on function public.mi_rol() from public;
grant execute on function public.mi_rol() to authenticated;

-- True si el usuario autenticado es admin o tiene el rol pedido.
create or replace function public.tiene_rol(p_rol text)
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and (is_admin = true or role = p_rol or role = 'admin')
  );
$$;

revoke all on function public.tiene_rol(text) from public;
grant execute on function public.tiene_rol(text) to authenticated;

-- True si el usuario autenticado es admin o contador (ve lo financiero: costo/utilidad).
create or replace function public.tiene_finanzas()
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and (is_admin = true or role in ('admin', 'contador'))
  );
$$;

revoke all on function public.tiene_finanzas() from public;
grant execute on function public.tiene_finanzas() to authenticated;

-- ---------- LECTURA POR ROL ----------
-- Catálogo / inventario / bodega: bodeguero, operador, admin.
-- (contador no entra acá; ve lo financiero en ventas/caja.)

drop policy if exists "Inventario: lee equipo" on public.inventory;
create policy "Inventario: lee equipo" on public.inventory
  for select to authenticated
  using (public.tiene_rol('bodeguero') or public.tiene_rol('operador'));

drop policy if exists "Movimientos: lee equipo" on public.inventory_movements;
create policy "Movimientos: lee equipo" on public.inventory_movements
  for select to authenticated
  using (public.tiene_rol('bodeguero') or public.tiene_rol('operador'));

drop policy if exists "Insumos: lee equipo" on public.insumos;
create policy "Insumos: lee equipo" on public.insumos
  for select to authenticated
  using (public.tiene_rol('bodeguero') or public.tiene_rol('operador'));

drop policy if exists "Insumos mov: lee equipo" on public.insumos_movimientos;
create policy "Insumos mov: lee equipo" on public.insumos_movimientos
  for select to authenticated
  using (public.tiene_rol('bodeguero') or public.tiene_rol('operador'));

drop policy if exists "Proveedores: lee equipo" on public.proveedores;
create policy "Proveedores: lee equipo" on public.proveedores
  for select to authenticated
  using (public.tiene_rol('bodeguero') or public.tiene_rol('operador'));

-- Pedidos / operación / despacho: operador, vendedor, transportista, admin.
drop policy if exists "Orders: lee equipo" on public.orders;
create policy "Orders: lee equipo" on public.orders
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('transportista'));

drop policy if exists "Order items: lee equipo" on public.order_items;
create policy "Order items: lee equipo" on public.order_items
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('transportista'));

drop policy if exists "Historial pedido: lee equipo" on public.pedido_estado_historial;
create policy "Historial pedido: lee equipo" on public.pedido_estado_historial
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('transportista'));

drop policy if exists "Despachos: lee equipo" on public.despachos;
create policy "Despachos: lee equipo" on public.despachos
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('transportista'));

drop policy if exists "Incidencias: lee equipo" on public.incidencias_entrega;
create policy "Incidencias: lee equipo" on public.incidencias_entrega
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('transportista'));

-- Clientes: operador, vendedor, cajero, admin.
drop policy if exists "Profiles: lee equipo" on public.profiles;
create policy "Profiles: lee equipo" on public.profiles
  for select to authenticated
  using (public.tiene_rol('operador') or public.tiene_rol('vendedor') or public.tiene_rol('cajero'));

-- Ventas / caja / finanzas: contador, cajero, vendedor (solo lectura) + admin.
drop policy if exists "Ventas: lee equipo" on public.ventas;
create policy "Ventas: lee equipo" on public.ventas
  for select to authenticated
  using (public.tiene_rol('contador') or public.tiene_rol('cajero') or public.tiene_rol('vendedor'));

drop policy if exists "Caja mov: lee equipo" on public.caja_movimientos;
create policy "Caja mov: lee equipo" on public.caja_movimientos
  for select to authenticated
  using (public.tiene_finanzas() or public.tiene_rol('cajero'));

drop policy if exists "Caja cierres: lee equipo" on public.caja_cierres;
create policy "Caja cierres: lee equipo" on public.caja_cierres
  for select to authenticated
  using (public.tiene_finanzas() or public.tiene_rol('cajero'));

drop policy if exists "Pagos: lee equipo" on public.pagos;
create policy "Pagos: lee equipo" on public.pagos
  for select to authenticated
  using (public.tiene_finanzas() or public.tiene_rol('cajero') or public.tiene_rol('vendedor'));

drop policy if exists "Reembolsos: lee equipo" on public.reembolsos;
create policy "Reembolsos: lee equipo" on public.reembolsos
  for select to authenticated
  using (public.tiene_finanzas() or public.tiene_rol('contador'));

-- Config / promos / marketing: community_manager, admin.
drop policy if exists "Config: lee equipo" on public.config_operativa;
create policy "Config: lee equipo" on public.config_operativa
  for select to authenticated
  using (public.tiene_rol('community_manager'));

drop policy if exists "Promociones: lee equipo" on public.promociones;
create policy "Promociones: lee equipo" on public.promociones
  for select to authenticated
  using (public.tiene_rol('community_manager'));
