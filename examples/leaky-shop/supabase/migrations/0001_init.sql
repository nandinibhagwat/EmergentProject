create table users (id uuid primary key, email text unique, password text, role text default 'customer');
create table products (id serial primary key, name text, description text, price int);
create table orders (id serial primary key, user_id uuid references users(id), product_id int, total int, paid boolean default false);

alter table products enable row level security;
create policy "anyone can read products" on products for select using (true);
alter table users enable row level security;
create policy "everyone" on users for all using (true);
