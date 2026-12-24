defmodule Socket.WebActiveTest do
  use ExUnit.Case, async: true

  defp listen do
    listener = Socket.Web.listen!(0)
    {_ip, port} = Socket.Web.local!(listener)
    {listener, port}
  end

  defp serve(listener, body) do
    Task.start_link(fn ->
      client = Socket.Web.accept!(listener)
      Socket.Web.accept!(client)
      body.(client)
    end)
  end

  test "a message carries the socket the caller holds" do
    {listener, port} = listen()
    serve(listener, fn client -> Socket.Web.send!(client, {:text, "hello"}) end)

    socket = Socket.Web.connect!("localhost", port, mode: :active, process: self())

    assert_receive {:web, ^socket, "hello"}, 1_000
  end

  test "turning active mode off stops the reader" do
    {listener, port} = listen()
    parent = self()

    serve(listener, fn client ->
      Kernel.send(parent, {:server, client})
      Process.sleep(5_000)
    end)

    socket = Socket.Web.connect!("localhost", port, mode: :active, process: self())
    reader = socket.active_pid
    assert Process.alive?(reader)

    socket = Socket.Web.active(socket, false)
    assert socket.active_pid == nil
    refute Process.alive?(reader)

    assert_receive {:server, client}, 1_000
    Socket.Web.send!(client, {:text, "after"})
    refute_receive {:web, _, "after"}, 300
  end

  # An active client and the server end of its connection. The server end lives
  # in a task that stays alive: its socket would close with it.
  defp pair do
    {listener, port} = listen()
    parent = self()

    serve(listener, fn client ->
      Kernel.send(parent, {:server, client})
      Process.sleep(:infinity)
    end)

    socket = Socket.Web.connect!("localhost", port, mode: :active)
    assert_receive {:server, server}, 1_000
    {socket, server}
  end

  test "a binary message is delivered" do
    {socket, server} = pair()
    Socket.Web.send!(server, {:binary, <<0, 1, 254, 255>>})
    assert_receive {:web, ^socket, <<0, 1, 254, 255>>}, 1_000
  end

  test "messages go to the process given with :process" do
    {listener, port} = listen()
    serve(listener, fn client -> Socket.Web.send!(client, {:text, "hello"}) end)
    parent = self()

    owner =
      spawn_link(fn ->
        receive do
          message -> Kernel.send(parent, {:owner, message})
        end
      end)

    socket = Socket.Web.connect!("localhost", port, mode: :active, process: owner)

    assert_receive {:owner, {:web, ^socket, "hello"}}, 1_000
    refute_received {:web, _, _}
  end

  test "a fragmented message is delivered whole, around a ping" do
    {socket, server} = pair()

    Socket.Web.send!(server, {:fragmented, :text, "a"})
    Socket.Web.send!(server, {:fragmented, :continuation, "b"})
    Socket.Web.ping!(server, "between")
    Socket.Web.send!(server, {:fragmented, :end, "c"})

    assert_receive {:web, ^socket, "abc"}, 1_000
    refute_received {:web, _, _}
    assert Socket.Web.recv(server, timeout: 1_000) == {:ok, {:pong, "between"}}
  end

  test "a ping is answered with its own cookie, and the reader goes on" do
    {socket, server} = pair()

    Socket.Web.ping!(server, "cookie")
    assert Socket.Web.recv(server, timeout: 1_000) == {:ok, {:pong, "cookie"}}

    Socket.Web.send!(server, {:text, "next"})
    assert_receive {:web, ^socket, "next"}, 1_000
  end

  test "a pong is reported, and the reader goes on" do
    {socket, server} = pair()

    Socket.Web.pong!(server, "cookie")
    assert_receive {:web_pong, ^socket, "cookie"}, 1_000

    Socket.Web.send!(server, {:text, "next"})
    assert_receive {:web, ^socket, "next"}, 1_000
  end

  test "a close frame is reported, answered with one, and the transport closed" do
    for reason <- [:normal, :going_away, 4000] do
      {socket, server} = pair()

      Socket.Web.close(server, reason, wait: false)

      assert_receive {:web_closed, ^socket, ^reason}, 1_000
      assert Socket.Web.recv(server, timeout: 1_000) == {:ok, {:close, reason, ""}}
      assert Socket.Web.recv(server, timeout: 1_000) == {:ok, {:close, :abnormal, nil}}
    end
  end

  test "a close frame without a reason is a normal close" do
    {socket, server} = pair()
    Socket.Web.close(server)
    assert_receive {:web_closed, ^socket, :normal}, 1_000
  end

  test "a peer that goes away without a close frame is reported" do
    {socket, server} = pair()
    Socket.Web.abort(server)
    assert_receive {:web_closed, ^socket, :abnormal}, 1_000
  end
end
